package com.chalomobility.attestation.server

import com.chalomobility.attestation.model.AttestationBackend
import com.chalomobility.attestation.model.ChallengeResponse
import com.chalomobility.attestation.model.DeviceInfo
import com.chalomobility.attestation.model.KeyDeliveryMode
import com.chalomobility.attestation.model.KeyProvisioningRequest
import com.chalomobility.attestation.model.KeyProvisioningResponse
import com.chalomobility.attestation.model.ProvisioningStatus
import com.chalomobility.attestation.model.RegistrationRequest
import com.chalomobility.attestation.model.RegistrationResponse
import com.chalomobility.attestation.model.RegistrationStatus
import com.chalomobility.attestation.model.Verdict
import com.chalomobility.attestation.model.WrappingKeyPurpose
import com.chalomobility.attestation.verifier.AttestationPolicy
import com.chalomobility.attestation.verifier.AttestationVerifier
import com.chalomobility.attestation.verifier.ChallengeStore
import com.chalomobility.attestation.verifier.Check
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.KeyDescription
import com.chalomobility.attestation.verifier.KeyRole
import com.chalomobility.attestation.verifier.KeyVerification
import com.chalomobility.attestation.verifier.RevocationChecker
import com.chalomobility.attestation.verifier.TimeSource
import com.chalomobility.attestation.verifier.TrustAnchors
import com.chalomobility.attestation.verifier.VerificationReport
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * In-process stand-in for the device-registration backend.
 *
 * It implements the same contract a real service would ([AttestationBackend]) and prints everything it
 * checks. It is **not** a security boundary: in production this code runs server-side, the credential
 * signing key lives in a KMS/HSM, state lives in a database, and the device talks to it over TLS.
 */
class MockAttestationServer(
    policy: AttestationPolicy,
    anchors: TrustAnchors = TrustAnchors.loadDefault(),
    revocation: RevocationChecker = RevocationChecker(),
    private val time: TimeSource = TimeSource.SYSTEM,
    private val logger: (String) -> Unit = { println(it) },
    private val credentialTtlMillis: Long = 24 * 60 * 60 * 1000L,
    private val maxClockSkewMillis: Long = 5 * 60 * 1000L,
) : AttestationBackend {

    class DeviceRecord(
        val deviceId: String,
        val signingKey: PublicKey,
        val wrappingKey: PublicKey,
        val wrappingPurpose: WrappingKeyPurpose,
        val trustTier: String,
        val deviceInfo: DeviceInfo,
        val registeredAtMillis: Long,
        val provisionedKeyIds: MutableList<String> = mutableListOf(),
    )

    private class Credential(val deviceId: String, val keyHash: String, val expiresAtMillis: Long)

    private val random = SecureRandom()
    private val challenges = ChallengeStore(time, random = random)
    private val verifier = AttestationVerifier(policy, anchors, revocation, time)
    private val devices = ConcurrentHashMap<String, DeviceRecord>()
    private val seenRequestNonces = ConcurrentHashMap<String, Long>()

    /** Signs device credentials. Demo only: in production this key lives in a KMS/HSM. */
    private val credentialKey: KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"), random)
        generateKeyPair()
    }

    fun registeredDevice(deviceId: String): DeviceRecord? = devices[deviceId]

    override fun issueChallenge(): ChallengeResponse {
        val issued = challenges.issue()
        log(
            "[server] Issued challenge id=${issued.challengeId} nonce=${Codec.mask(Codec.hex(issued.nonce), 6)} " +
                "(${issued.nonce.size} bytes, single use, expires in ${(issued.expiresAtMillis - time.nowMillis()) / 1000}s)",
        )
        return ChallengeResponse(issued.challengeId, Codec.b64(issued.nonce), issued.expiresAtMillis)
    }

    override fun registerDevice(request: RegistrationRequest): RegistrationResponse {
        val info = request.deviceInfo
        log(
            "[server] Registration request: ${info.manufacturer} ${info.model} (brand=${info.brand}, " +
                "SDK ${info.sdkInt}, patch ${info.securityPatch}, GMS=${info.gmsAvailable}), " +
                "signing chain=${request.signingKeyChainB64.size} certs, wrapping chain=${request.wrappingKeyChainB64.size} certs, " +
                "wrapping purpose=${request.wrappingKeyPurpose}",
        )

        val nonce = when (val consumed = challenges.consume(request.challengeId)) {
            is ChallengeStore.Consumed.Ok -> consumed.nonce
            is ChallengeStore.Consumed.Failed -> null.also { log("[server] Challenge rejected: ${consumed.reason}") }
        }
        val challengeCheck = Check(
            "Challenge freshness", nonce != null,
            if (nonce != null) "Challenge id known, unexpired, now consumed" else "Unknown, reused or expired challenge id",
        )

        val signingDer = decodeChain(request.signingKeyChainB64)
        val wrappingDer = decodeChain(request.wrappingKeyChainB64)
        if (signingDer == null || wrappingDer == null) {
            return reject(listOf("Malformed request: certificate chain is not valid Base64"), null)
        }

        val signing = verifier.verifyKey(KeyRole.SIGNING, signingDer, nonce)
        val wrapping = verifier.verifyKey(KeyRole.WRAPPING, wrappingDer, nonce, request.wrappingKeyPurpose)
        val report = VerificationReport(
            verifier.policyName,
            listOf(signing, wrapping),
            listOf(challengeCheck) +
                verifier.crossCheck(signing, wrapping) +
                listOf(
                    proofOfPossessionCheck(signing, request),
                    claimedVsAttestedCheck(info, signing.description),
                ),
        )
        log(report.prettyPrint())

        if (report.verdict == Verdict.REJECTED) return reject(report.failureReasons, report.trustTier)

        val signingKey = signing.chain.leaf!!.publicKey
        val wrappingKey = wrapping.chain.leaf!!.publicKey
        // Device id = hash of the attested identity key. A real fleet would also map it to the terminal serial
        // (from the vendor SDK or privileged ID attestation) for inventory.
        val keyHash = Codec.sha256Hex(signingKey.encoded)
        val deviceId = "dev_" + keyHash.take(32)
        val tier = report.trustTier ?: "UNKNOWN"
        devices[deviceId] = DeviceRecord(
            deviceId, signingKey, wrappingKey, request.wrappingKeyPurpose, tier, info, time.nowMillis(),
        )
        val expiresAt = time.nowMillis() + credentialTtlMillis
        val credential = issueCredential(deviceId, keyHash, tier, expiresAt)
        val mode = if (request.wrappingKeyPurpose == WrappingKeyPurpose.WRAP_KEY) KeyDeliveryMode.SECURE_IMPORT else KeyDeliveryMode.RSA_OAEP

        val response = RegistrationResponse(
            status = RegistrationStatus.REGISTERED,
            verdict = Verdict.TRUSTED,
            trustTier = tier,
            reasons = report.allChecks.filter { !it.passed && !it.required }.map { "warning – ${it.name}: ${it.detail}" },
            deviceId = deviceId,
            deviceCredential = credential,
            credentialExpiresAtEpochMs = expiresAt,
            keyDeliveryMode = mode,
        )
        log(
            "[server] → REGISTERED deviceId=$deviceId tier=$tier keyDelivery=$mode " +
                "credential=${Codec.mask(credential, 6)} (expires ${java.util.Date(expiresAt)})",
        )
        return response
    }

    override fun provisionKeys(request: KeyProvisioningRequest): KeyProvisioningResponse {
        log("[server] Key provisioning request from ${request.deviceId} (secure import supported: ${request.supportsSecureImport})")
        val record = devices[request.deviceId] ?: return deny("Unknown device")

        val credential = verifyCredential(request.deviceCredential) ?: return deny("Invalid or expired device credential")
        if (credential.deviceId != record.deviceId || credential.keyHash != Codec.sha256Hex(record.signingKey.encoded)) {
            return deny("Credential was not issued to this device")
        }
        val now = time.nowMillis()
        if (kotlin.math.abs(now - request.timestampEpochMs) > maxClockSkewMillis) return deny("Request timestamp outside allowed skew")
        seenRequestNonces.entries.removeIf { now - it.value > 2 * maxClockSkewMillis }
        if (seenRequestNonces.putIfAbsent(request.requestNonceB64, now) != null) return deny("Replayed request nonce")
        if (!verifySignature(record.signingKey, request.signedPayload(), request.signatureB64)) {
            return deny("Request signature does not verify with the attested device key")
        }
        log("[server]   credential OK, timestamp OK, nonce fresh, signature verified with attested key")

        val mode = when {
            record.wrappingPurpose == WrappingKeyPurpose.WRAP_KEY && request.supportsSecureImport -> KeyDeliveryMode.SECURE_IMPORT
            record.wrappingPurpose == WrappingKeyPurpose.DECRYPT -> KeyDeliveryMode.RSA_OAEP
            else -> return deny("Device registered a WRAP_KEY key but reports no secure import support; re-register with a DECRYPT key")
        }

        val keyId = "key_" + UUID.randomUUID().toString().replace("-", "").take(16)
        val keyMaterial = ByteArray(32).also(random::nextBytes) // e.g. a per-device data-encryption key
        try {
            val wrapped = when (mode) {
                KeyDeliveryMode.SECURE_IMPORT -> SecureKeyWrapper.wrap(keyMaterial, record.wrappingKey, random = random)
                KeyDeliveryMode.RSA_OAEP -> Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                    init(Cipher.ENCRYPT_MODE, record.wrappingKey, SecureKeyWrapper.OAEP_SPEC)
                    doFinal(keyMaterial)
                }
            }
            val keyCheck = keyCheckCiphertext(keyMaterial, keyId)
            record.provisionedKeyIds += keyId
            log(
                "[server] → Provisioned AES-256 $keyId via $mode: " +
                    (if (mode == KeyDeliveryMode.SECURE_IMPORT) SecureKeyWrapper.describe(wrapped) else "RSA-OAEP ciphertext ${wrapped.size}B") +
                    "; key-check ciphertext ${keyCheck.size}B. Plaintext key zeroed, never logged.",
            )
            return KeyProvisioningResponse(ProvisioningStatus.OK, null, keyId, mode, Codec.b64(wrapped), Codec.b64(keyCheck))
        } finally {
            keyMaterial.fill(0)
        }
    }

    // ── helpers ────────────────────────────────────────────────────────────────

    private fun reject(reasons: List<String>, tier: String?): RegistrationResponse {
        log("[server] → REJECTED: ${reasons.joinToString("; ")}")
        return RegistrationResponse(RegistrationStatus.REJECTED, Verdict.REJECTED, tier, reasons, null, null, null, null)
    }

    private fun deny(reason: String): KeyProvisioningResponse {
        log("[server] → Provisioning DENIED: $reason")
        return KeyProvisioningResponse(ProvisioningStatus.DENIED, reason, null, null, null, null)
    }

    private fun decodeChain(chain: List<String>): List<ByteArray>? = try {
        chain.map { Codec.unb64(it) }
    } catch (e: Exception) {
        null
    }

    private fun proofOfPossessionCheck(signing: KeyVerification, request: RegistrationRequest): Check {
        val leaf = signing.chain.leaf ?: return Check("Proof of possession", false, "No signing certificate")
        val ok = verifySignature(leaf.publicKey, request.signedPayload(), request.signatureB64)
        return Check(
            "Proof of possession", ok,
            if (ok) "Request signed by the attested key (SHA256withECDSA)" else "Request signature does not match the attested key",
        )
    }

    /**
     * Compares what the app claims with what the keystore attested (only when device-ID attestation is present).
     * Reported as a warning: attested IDs come from vendor-partition properties, which on some POS firmware
     * differ from the Build.* values the app reads. Use the attested values as the source of truth.
     */
    private fun claimedVsAttestedCheck(info: DeviceInfo, description: KeyDescription?): Check {
        val list = description?.enforced
        val attested = listOfNotNull(
            list?.idBrand?.let { Triple("brand", info.brand, it) },
            list?.idModel?.let { Triple("model", info.model, it) },
            list?.idManufacturer?.let { Triple("manufacturer", info.manufacturer, it) },
            list?.idDevice?.let { Triple("device", info.device, it) },
            list?.idProduct?.let { Triple("product", info.product, it) },
        )
        if (attested.isEmpty()) {
            return Check("Claimed vs attested device", true, "No device-ID attestation; claimed values are informational only", required = false)
        }
        val mismatches = attested.filter { (_, claimed, real) -> !claimed.equals(real, ignoreCase = true) }
        return Check(
            "Claimed vs attested device",
            mismatches.isEmpty(),
            if (mismatches.isEmpty()) "Attested ${attested.joinToString { it.first }} match the claimed values"
            else mismatches.joinToString { "${it.first}: claimed '${it.second}' vs attested '${it.third}'" },
            required = false,
        )
    }

    private fun verifySignature(key: PublicKey, payload: ByteArray, signatureB64: String): Boolean = try {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(payload)
            verify(Codec.unb64(signatureB64))
        }
    } catch (e: Exception) {
        false
    }

    /** Compact signed token: base64(payload) + "." + base64(ECDSA signature). Use a vetted JWT library in production. */
    private fun issueCredential(deviceId: String, keyHash: String, tier: String, expiresAt: Long): String {
        val payload = "v1|$deviceId|$keyHash|$tier|${time.nowMillis()}|$expiresAt".toByteArray(Charsets.UTF_8)
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(credentialKey.private)
            update(payload)
            sign()
        }
        return Codec.b64(payload) + "." + Codec.b64(sig)
    }

    private fun verifyCredential(token: String): Credential? = try {
        val parts = token.split(".")
        require(parts.size == 2)
        val payload = Codec.unb64(parts[0])
        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(credentialKey.public)
            update(payload)
            verify(Codec.unb64(parts[1]))
        }
        val fields = String(payload, Charsets.UTF_8).split("|")
        if (!ok || fields.size != 6 || fields[0] != "v1") {
            null
        } else {
            val expiresAt = fields[5].toLong()
            if (time.nowMillis() > expiresAt) null else Credential(fields[1], fields[2], expiresAt)
        }
    } catch (e: Exception) {
        null
    }

    private fun keyCheckCiphertext(keyMaterial: ByteArray, keyId: String): ByteArray {
        val iv = ByteArray(12).also(random::nextBytes)
        val ct = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyMaterial, "AES"), GCMParameterSpec(128, iv))
            doFinal(KeyProvisioningResponse.keyCheckPlaintext(keyId))
        }
        return iv + ct
    }

    private fun log(message: String) = logger(message)
}
