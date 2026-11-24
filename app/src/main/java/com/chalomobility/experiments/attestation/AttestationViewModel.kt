package com.chalomobility.experiments.attestation

import android.app.Application
import android.content.pm.ApplicationInfo
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.chalomobility.attestation.model.RegistrationRequest
import com.chalomobility.attestation.model.RegistrationResponse
import com.chalomobility.attestation.model.RegistrationStatus
import com.chalomobility.attestation.model.WrappingKeyPurpose
import com.chalomobility.attestation.server.MockAttestationServer
import com.chalomobility.attestation.verifier.AttestationPolicy
import com.chalomobility.attestation.verifier.Codec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class StepState { PENDING, RUNNING, DONE, FAILED }

data class AttestationUiState(
    val busy: Boolean = false,
    val demoPolicy: Boolean = false,
    val capabilities: StepState = StepState.PENDING,
    val registration: StepState = StepState.PENDING,
    val provisioning: StepState = StepState.PENDING,
    val headline: String = "Not started",
    val trusted: Boolean? = null,
)

/**
 * Drives the sample flow: capabilities → attestation + registration → key provisioning.
 * Everything runs on Dispatchers.IO: Keystore RSA/StrongBox key generation can take seconds, and the mock
 * backend fetches Google's revocation list over the network.
 */
class AttestationViewModel(app: Application) : AndroidViewModel(app) {

    val log = AttestationLog(logcatEnabled = (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)

    private val _state = MutableStateFlow(AttestationUiState())
    val state: StateFlow<AttestationUiState> = _state.asStateFlow()

    // Created on demand: both need Android 7.0+ Keystore APIs and the app may run on older POS firmware.
    private var client: KeyAttestationClient? = null
    private var provisioner: SecureKeyProvisioner? = null

    private var capabilities: DeviceCapabilities? = null
    private var server: MockAttestationServer? = null
    private var registration: RegistrationResponse? = null

    fun setDemoPolicy(enabled: Boolean) {
        if (_state.value.busy) return
        server = null
        registration = null
        _state.update {
            it.copy(
                demoPolicy = enabled, registration = StepState.PENDING, provisioning = StepState.PENDING,
                trusted = null, headline = if (enabled) "Demo policy ON – not for production" else "Strict policy",
            )
        }
    }

    fun clearLog() = log.clear()

    fun checkCapabilities() = launchStep { capabilitiesStep() }

    fun attestAndRegister() = launchStep {
        if (capabilities == null) capabilitiesStep()
        registerStep()
    }

    fun provisionKeys() = launchStep {
        if (registration?.status != RegistrationStatus.REGISTERED) {
            log.error("Device is not registered yet – run 'Attest & register' first")
            return@launchStep
        }
        provisionStep()
    }

    fun runAll() = launchStep {
        capabilitiesStep()
        if (registerStep()) provisionStep()
    }

    private fun launchStep(block: suspend () -> Unit) {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true) }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
            } catch (e: Exception) {
                log.error("Unexpected error: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    // ── Step 1: capabilities ───────────────────────────────────────────────────

    private fun capabilitiesStep() {
        step(Step.CAPABILITIES, StepState.RUNNING)
        log.section("1. DEVICE CAPABILITIES (client)")
        var caps = DeviceCapabilityChecker(getApplication(), log).check()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) caps = caps.copy(secureImportWorks = provisioner().probeSecureImport())
        capabilities = caps
        step(Step.CAPABILITIES, StepState.DONE)
    }

    // ── Step 2: attestation + registration ─────────────────────────────────────

    private fun registerStep(): Boolean {
        val caps = capabilities ?: return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            log.error(
                "Android Key Attestation needs Android 7.0 (API 24)+; this device runs API ${Build.VERSION.SDK_INT}. " +
                    "Use the terminal vendor's secure-processor / remote key injection path instead.",
            )
            fail(Step.REGISTRATION, "Key attestation unavailable below Android 7.0")
            return false
        }
        val client = client()
        step(Step.REGISTRATION, StepState.RUNNING)
        step(Step.PROVISIONING, StepState.PENDING)
        _state.update { it.copy(trusted = null, headline = "Attesting…") }
        val backend = server ?: createServer(caps).also { server = it }

        log.section("2. KEY ATTESTATION (client)")
        val challenge = backend.issueChallenge()
        val nonce = Codec.unb64(challenge.nonceB64)
        log.info("Received challenge ${challenge.challengeId} (${nonce.size} bytes)")

        val purpose = if (caps.secureImportWorks == true) WrappingKeyPurpose.WRAP_KEY else WrappingKeyPurpose.DECRYPT
        val (signing, wrapping) = try {
            val s = client.generateSigningKey(nonce, caps)
            client.printAttestation("Identity (signing) key", s)
            val w = client.generateWrappingKey(nonce, purpose, caps)
            client.printAttestation("Key-delivery ($purpose) key", w)
            s to w
        } catch (e: KeyAttestationClient.AttestationUnsupportedException) {
            log.error(e.message ?: "Attestation unsupported")
            fail(Step.REGISTRATION, "Key attestation unsupported on this device")
            return false
        }

        val payload = RegistrationRequest.signedPayload(challenge.challengeId, caps.deviceInfo, signing.chainB64, wrapping.chainB64, purpose)
        val request = RegistrationRequest(
            challenge.challengeId, caps.deviceInfo, signing.chainB64, wrapping.chainB64, purpose, Codec.b64(client.sign(payload)),
        )
        log.info("Registration request signed with the attested identity key (proof of possession)")

        log.section("3. VERIFICATION (mock backend)")
        val response = backend.registerDevice(request)
        registration = response

        log.section("REGISTRATION RESPONSE")
        log.info("status=${response.status} verdict=${response.verdict} tier=${response.trustTier ?: "-"}")
        response.deviceId?.let { log.info("deviceId=$it") }
        response.deviceCredential?.let { log.info("credential=${Codec.mask(it, 6)} (expires ${java.util.Date(response.credentialExpiresAtEpochMs ?: 0)})") }
        response.keyDeliveryMode?.let { log.info("keyDelivery=$it") }
        response.reasons.forEach { if (response.status == RegistrationStatus.REGISTERED) log.warn(it) else log.error(it) }

        return if (response.status == RegistrationStatus.REGISTERED) {
            step(Step.REGISTRATION, StepState.DONE)
            _state.update { it.copy(trusted = true, headline = "Registered (${response.trustTier}) – ready for key provisioning") }
            true
        } else {
            fail(Step.REGISTRATION, "Device REJECTED – see reasons")
            false
        }
    }

    // ── Step 3: key provisioning ───────────────────────────────────────────────

    private fun provisionStep() {
        val reg = registration ?: return
        val backend = server ?: return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        step(Step.PROVISIONING, StepState.RUNNING)
        log.section("4. SECURE KEY PROVISIONING")
        try {
            val result = provisioner().provision(backend, reg, capabilities?.secureImportWorks == true)
            log.section("RESULT")
            log.ok("DEVICE VERIFIED – secure keys provisioned")
            log.ok("deviceId=${reg.deviceId} tier=${reg.trustTier} key=${result.keyId} mode=${result.mode} storage=${result.storage}")
            log.info("The device can now receive further secrets over requests signed by its attested key.")
            step(Step.PROVISIONING, StepState.DONE)
            _state.update { it.copy(trusted = true, headline = "Verified & provisioned (${reg.trustTier}, ${result.mode})") }
        } catch (e: Exception) {
            log.error("Provisioning failed: ${e.javaClass.simpleName}: ${e.message}")
            fail(Step.PROVISIONING, "Provisioning failed")
        }
    }

    @RequiresApi(Build.VERSION_CODES.N)
    private fun client(): KeyAttestationClient = client ?: KeyAttestationClient(log).also { client = it }

    @RequiresApi(Build.VERSION_CODES.N)
    private fun provisioner(): SecureKeyProvisioner =
        provisioner ?: SecureKeyProvisioner(getApplication(), log, client()).also { provisioner = it }

    private fun createServer(caps: DeviceCapabilities): MockAttestationServer {
        val pkg = getApplication<Application>().packageName
        // A real backend has the expected signer digest as fixed configuration. The sample reads it at runtime
        // so it works with any debug keystore.
        val policy = if (_state.value.demoPolicy) {
            AttestationPolicy.demoLenient(pkg, caps.signerDigestsHex)
        } else {
            AttestationPolicy.strict(pkg, caps.signerDigestsHex)
        }
        return MockAttestationServer(policy = policy, logger = { log.block(it) })
    }

    private enum class Step { CAPABILITIES, REGISTRATION, PROVISIONING }

    private fun step(step: Step, value: StepState) = _state.update {
        when (step) {
            Step.CAPABILITIES -> it.copy(capabilities = value)
            Step.REGISTRATION -> it.copy(registration = value)
            Step.PROVISIONING -> it.copy(provisioning = value)
        }
    }

    private fun fail(step: Step, headline: String) {
        step(step, StepState.FAILED)
        _state.update { it.copy(trusted = false, headline = headline) }
    }
}
