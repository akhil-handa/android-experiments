package com.chalomobility.experiments.attestation

import android.app.Application
import android.content.pm.ApplicationInfo
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.chalomobility.attestation.simple.SimpleAttestationBackend
import com.chalomobility.attestation.simple.SimpleVerificationResult
import com.chalomobility.attestation.verifier.Codec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class SimpleAttestationUiState(
    val running: Boolean = false,
    val challengeId: String? = null,
    /** Set when the device produced attestation data. */
    val deviceSummary: List<String>? = null,
    /** Set when the device could not produce attestation data. */
    val deviceFailure: AttestationOutcome.Failed? = null,
    /** Set when the backend evaluated the data. */
    val result: SimpleVerificationResult? = null,
    val unexpectedError: String? = null,
)

/**
 * Runs the simple flow: backend challenge → device attestation → backend verification.
 * Runs on Dispatchers.IO: key generation can take seconds and the backend fetches Google's revocation list.
 */
class SimpleAttestationViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(SimpleAttestationUiState())
    val state: StateFlow<SimpleAttestationUiState> = _state.asStateFlow()

    private val logcat = (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    private val client = SimpleAttestationClient()
    private var backend: SimpleAttestationBackend? = null

    fun run() {
        if (_state.value.running) return
        _state.value = SimpleAttestationUiState(running = true)
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { runFlow() }
            } catch (e: Exception) {
                log("Unexpected error: ${e.javaClass.simpleName}: ${e.message}")
                _state.update { it.copy(unexpectedError = "${e.javaClass.simpleName}: ${e.message}") }
            } finally {
                _state.update { it.copy(running = false) }
            }
        }
    }

    private fun runFlow() {
        val server = backend ?: SimpleAttestationBackend(logger = ::log).also { backend = it }

        // 1. Backend issues a nonce.
        val challenge = server.issueChallenge()
        _state.update { it.copy(challengeId = challenge.challengeId) }

        // 2. Device creates the attestation data, or explains why it can't.
        when (val outcome = client.createAttestation(challenge.challengeId, Codec.unb64(challenge.nonceB64))) {
            is AttestationOutcome.Failed -> {
                log("Device could not attest at '${outcome.step}': ${outcome.reason} ${outcome.technicalDetail ?: ""}")
                _state.update { it.copy(deviceFailure = outcome) }
            }
            is AttestationOutcome.Ready -> {
                val req = outcome.request
                val summary = listOf(
                    "Key '${req.keyAlias}' generated in ${outcome.keyStorage} with the backend's challenge",
                    "Certificate chain: ${req.certificateChainB64.size} certificates (Base64 DER), private key stays on the device",
                    "Device: ${req.manufacturer} ${req.model}, Android ${req.osRelease} (API ${req.sdkInt})",
                )
                summary.forEach { log("[device] $it") }
                _state.update { it.copy(deviceSummary = summary) }

                // 3. Backend verifies the chain and evaluates the attestation record, independently.
                val result = server.verify(req)
                _state.update { it.copy(result = result) }
            }
        }
    }

    private fun log(message: String) {
        if (logcat) message.lines().forEach { Log.d(TAG, it) }
    }

    companion object {
        private const val TAG = "Attestation"
    }
}
