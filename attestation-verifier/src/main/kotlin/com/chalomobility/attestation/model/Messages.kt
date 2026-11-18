package com.chalomobility.attestation.model

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/*
 * Wire models exchanged between the device and the attestation backend.
 *
 * Binary values are carried as standard Base64 strings so these classes map 1:1 onto a JSON API
 * later. Everything a device signs goes through [Canonical.encode], so the exact bytes are
 * unambiguous on both sides.
 *
 * Avoid java.time / java.util.Base64 in this module: the app targets API 24 and both are API 26+.
 */

/** Purpose of the second (key-delivery) key the device attests during registration. */
enum class WrappingKeyPurpose {
    /** RSA key with PURPOSE_WRAP_KEY (API 28+): enables Android Secure Key Import. */
    WRAP_KEY,

    /** RSA key with PURPOSE_DECRYPT: fallback RSA-OAEP envelope delivery. */
    DECRYPT,
}

enum class KeyDeliveryMode { SECURE_IMPORT, RSA_OAEP }

enum class Verdict { TRUSTED, REJECTED }

enum class RegistrationStatus { REGISTERED, REJECTED }

enum class ProvisioningStatus { OK, DENIED }

data class ChallengeResponse(
    val challengeId: String,
    val nonceB64: String,
    val expiresAtEpochMs: Long,
)

data class DeviceInfo(
    val manufacturer: String,
    val brand: String,
    val model: String,
    val device: String,
    val product: String,
    val sdkInt: Int,
    val osRelease: String,
    val securityPatch: String,
    val gmsAvailable: Boolean,
    val appPackage: String,
) {
    fun canonicalFields(): List<String> = listOf(
        manufacturer, brand, model, device, product, sdkInt.toString(), osRelease, securityPatch,
        gmsAvailable.toString(), appPackage,
    )
}

data class RegistrationRequest(
    val challengeId: String,
    val deviceInfo: DeviceInfo,
    /** Leaf-first DER certificates of the attested EC signing (identity) key. */
    val signingKeyChainB64: List<String>,
    /** Leaf-first DER certificates of the attested RSA key-delivery key. */
    val wrappingKeyChainB64: List<String>,
    val wrappingKeyPurpose: WrappingKeyPurpose,
    /** SHA256withECDSA over [signedPayload] made with the attested signing key (proof of possession). */
    val signatureB64: String,
) {
    fun signedPayload(): ByteArray = signedPayload(
        challengeId, deviceInfo, signingKeyChainB64, wrappingKeyChainB64, wrappingKeyPurpose,
    )

    companion object {
        fun signedPayload(
            challengeId: String,
            deviceInfo: DeviceInfo,
            signingKeyChainB64: List<String>,
            wrappingKeyChainB64: List<String>,
            wrappingKeyPurpose: WrappingKeyPurpose,
        ): ByteArray = Canonical.encode(
            listOf("chalo-device-registration-v1", challengeId) +
                deviceInfo.canonicalFields() +
                listOf(
                    signingKeyChainB64.joinToString(","),
                    wrappingKeyChainB64.joinToString(","),
                    wrappingKeyPurpose.name,
                ),
        )
    }
}

data class RegistrationResponse(
    val status: RegistrationStatus,
    val verdict: Verdict,
    /** STRONGBOX / TEE / SOFTWARE, or null when nothing could be parsed. */
    val trustTier: String?,
    val reasons: List<String>,
    val deviceId: String?,
    /** Bearer credential bound to the attested key. Null when rejected. Never log it in full. */
    val deviceCredential: String?,
    val credentialExpiresAtEpochMs: Long?,
    val keyDeliveryMode: KeyDeliveryMode?,
)

data class KeyProvisioningRequest(
    val deviceId: String,
    val deviceCredential: String,
    val requestNonceB64: String,
    val timestampEpochMs: Long,
    val supportsSecureImport: Boolean,
    /** SHA256withECDSA over [signedPayload] made with the attested signing key. */
    val signatureB64: String,
) {
    fun signedPayload(): ByteArray =
        signedPayload(deviceId, deviceCredential, requestNonceB64, timestampEpochMs, supportsSecureImport)

    companion object {
        fun signedPayload(
            deviceId: String,
            deviceCredential: String,
            requestNonceB64: String,
            timestampEpochMs: Long,
            supportsSecureImport: Boolean,
        ): ByteArray = Canonical.encode(
            listOf(
                "chalo-key-provisioning-v1", deviceId, deviceCredential, requestNonceB64,
                timestampEpochMs.toString(), supportsSecureImport.toString(),
            ),
        )
    }
}

data class KeyProvisioningResponse(
    val status: ProvisioningStatus,
    val reason: String?,
    val keyId: String?,
    val mode: KeyDeliveryMode?,
    /** SECURE_IMPORT: DER SecureKeyWrapper. RSA_OAEP: RSA-OAEP ciphertext of the raw AES key. */
    val wrappedKeyB64: String?,
    /**
     * AES-GCM encryption (12-byte IV || ciphertext+tag) of [keyCheckPlaintext] under the delivered key.
     * The device decrypts it after import to prove it holds the same key as the server.
     */
    val keyCheckCiphertextB64: String?,
) {
    companion object {
        fun keyCheckPlaintext(keyId: String): ByteArray = "chalo-key-check:$keyId".toByteArray(Charsets.UTF_8)
    }
}

/** Server-side API surface. [com.chalomobility.attestation.server.MockAttestationServer] implements it in-process. */
interface AttestationBackend {
    fun issueChallenge(): ChallengeResponse
    fun registerDevice(request: RegistrationRequest): RegistrationResponse
    fun provisionKeys(request: KeyProvisioningRequest): KeyProvisioningResponse
}

/** Unambiguous, length-prefixed encoding of a list of strings, used for everything that gets signed. */
object Canonical {
    fun encode(fields: List<String>): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.writeInt(fields.size)
            for (field in fields) {
                val bytes = field.toByteArray(Charsets.UTF_8)
                data.writeInt(bytes.size)
                data.write(bytes)
            }
        }
        return out.toByteArray()
    }
}
