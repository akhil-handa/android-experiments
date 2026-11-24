package com.chalomobility.experiments.attestation

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.security.keystore.WrappedKeyEntry
import androidx.annotation.RequiresApi
import androidx.core.content.edit
import com.chalomobility.attestation.model.AttestationBackend
import com.chalomobility.attestation.model.KeyDeliveryMode
import com.chalomobility.attestation.model.KeyProvisioningRequest
import com.chalomobility.attestation.model.KeyProvisioningResponse
import com.chalomobility.attestation.model.ProvisioningStatus
import com.chalomobility.attestation.model.RegistrationResponse
import com.chalomobility.attestation.server.SecureKeyWrapper
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.experiments.attestation.KeyAttestationClient.Companion.ANDROID_KEYSTORE
import com.chalomobility.experiments.attestation.KeyAttestationClient.Companion.WRAPPING_ALIAS
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * After registration, fetches a server-generated AES-256 key and installs it in AndroidKeyStore.
 *
 * - SECURE_IMPORT (API 28+): the key arrives as a SecureKeyWrapper and is unwrapped inside secure hardware.
 *   Its plaintext never exists in app memory.
 * - RSA_OAEP (fallback): the key is RSA-OAEP decrypted by the Keystore key-delivery key, then imported.
 *   The plaintext is briefly in app memory and zeroed right after, which is weaker; the log says so.
 */
@RequiresApi(Build.VERSION_CODES.N)
class SecureKeyProvisioner(
    private val context: Context,
    private val log: AttestationLog,
    private val client: KeyAttestationClient,
) {
    class Result(val keyId: String, val mode: KeyDeliveryMode, val storage: String)

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private val random = SecureRandom()

    /**
     * Checks that secure import actually works on this firmware by importing a throwaway key wrapped with
     * the same [SecureKeyWrapper] code the backend uses. Some POS builds expose the API but fail inside Keymaster.
     */
    fun probeSecureImport(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            log.info("Secure import probe skipped (API < 28)")
            return false
        }
        return try {
            probe().also { log.ok("Secure key import probe succeeded → server will use SECURE_IMPORT") }
        } catch (e: Exception) {
            log.warn("Secure key import probe failed (${e.javaClass.simpleName}: ${e.message}) → RSA-OAEP fallback")
            false
        } finally {
            keyStore.deleteEntry(PROBE_WRAPPING_ALIAS)
            keyStore.deleteEntry(PROBE_IMPORTED_ALIAS)
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun probe(): Boolean {
        val wrappingKey = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE).run {
            initialize(
                KeyGenParameterSpec.Builder(PROBE_WRAPPING_ALIAS, KeyProperties.PURPOSE_WRAP_KEY)
                    .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                    .build(),
            )
            generateKeyPair()
        }
        val material = ByteArray(32).also(random::nextBytes)
        val wrapped = try {
            SecureKeyWrapper.wrap(material, wrappingKey.public)
        } finally {
            material.fill(0)
        }
        keyStore.setEntry(PROBE_IMPORTED_ALIAS, wrappedEntry(wrapped, PROBE_WRAPPING_ALIAS), null)
        return keyStore.getKey(PROBE_IMPORTED_ALIAS, null) is SecretKey
    }

    fun provision(backend: AttestationBackend, registration: RegistrationResponse, secureImportSupported: Boolean): Result {
        val deviceId = registration.deviceId ?: throw IllegalStateException("Device is not registered")
        val credential = registration.deviceCredential ?: throw IllegalStateException("No device credential")

        val nonce = Codec.b64(ByteArray(16).also(random::nextBytes))
        val timestamp = System.currentTimeMillis()
        val payload = KeyProvisioningRequest.signedPayload(deviceId, credential, nonce, timestamp, secureImportSupported)
        val request = KeyProvisioningRequest(deviceId, credential, nonce, timestamp, secureImportSupported, Codec.b64(client.sign(payload)))
        log.info("Requesting keys: deviceId=$deviceId, credential=${Codec.mask(credential, 6)}, signed with attested key")

        val response = backend.provisionKeys(request)
        if (response.status != ProvisioningStatus.OK) {
            throw IllegalStateException("Provisioning denied: ${response.reason}")
        }
        val mode = response.mode ?: throw IllegalStateException("No delivery mode")
        val keyId = response.keyId ?: throw IllegalStateException("No key id")
        val wrapped = Codec.unb64(response.wrappedKeyB64 ?: throw IllegalStateException("No wrapped key"))

        keyStore.deleteEntry(PROVISIONED_KEY_ALIAS)
        when (mode) {
            KeyDeliveryMode.SECURE_IMPORT -> importSecurely(wrapped)
            KeyDeliveryMode.RSA_OAEP -> importViaRsaOaep(wrapped)
        }

        val key = keyStore.getKey(PROVISIONED_KEY_ALIAS, null) as SecretKey
        val storage = describeStorage(key)
        log.ok("Key $keyId installed as '$PROVISIONED_KEY_ALIAS' via $mode ($storage)")

        verifyKeyCheck(key, keyId, response)
        selfTest(key)
        persist(deviceId, credential, keyId)
        return Result(keyId, mode, storage)
    }

    private fun importSecurely(wrapped: ByteArray) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) throw IllegalStateException("Secure import requires API 28")
        log.info("Importing SecureKeyWrapper (${wrapped.size} bytes) – unwrapped inside secure hardware")
        keyStore.setEntry(PROVISIONED_KEY_ALIAS, wrappedEntry(wrapped, WRAPPING_ALIAS), null)
    }

    private fun importViaRsaOaep(wrapped: ByteArray) {
        log.warn("RSA-OAEP fallback: plaintext key briefly in app memory before Keystore import")
        val privateKey = keyStore.getKey(WRAPPING_ALIAS, null) as PrivateKey
        val raw = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
            init(Cipher.DECRYPT_MODE, privateKey, SecureKeyWrapper.OAEP_SPEC)
            doFinal(wrapped)
        }
        try {
            keyStore.setEntry(
                PROVISIONED_KEY_ALIAS,
                KeyStore.SecretKeyEntry(SecretKeySpec(raw, KeyProperties.KEY_ALGORITHM_AES)),
                KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
        } finally {
            raw.fill(0)
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun wrappedEntry(wrapped: ByteArray, wrappingAlias: String) =
        WrappedKeyEntry(wrapped, wrappingAlias, "RSA/ECB/OAEPPadding", SecureKeyWrapper.OAEP_SPEC)

    /** Decrypts the server's key-check ciphertext: proves device and server hold the same key. */
    private fun verifyKeyCheck(key: SecretKey, keyId: String, response: KeyProvisioningResponse) {
        val blob = Codec.unb64(response.keyCheckCiphertextB64 ?: throw IllegalStateException("No key-check value"))
        val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
            doFinal(blob, 12, blob.size - 12)
        }
        if (!plain.contentEquals(KeyProvisioningResponse.keyCheckPlaintext(keyId))) {
            throw IllegalStateException("Key check failed: installed key does not match the server's key")
        }
        log.ok("Key check: server ciphertext decrypted with the installed key – keys match")
    }

    /** Local encrypt/decrypt round trip; Keystore picks the IV for encryption. */
    private fun selfTest(key: SecretKey) {
        val message = "chalo secure channel self-test".toByteArray()
        val enc = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = enc.doFinal(message)
        val pt = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, enc.iv))
            doFinal(ct)
        }
        if (!pt.contentEquals(message)) throw IllegalStateException("AES-GCM self-test failed")
        log.ok("AES-GCM self-test with the provisioned key passed")
    }

    @Suppress("DEPRECATION")
    private fun describeStorage(key: SecretKey): String = try {
        val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val level = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "secure hardware"
            }
        } else {
            if (info.isInsideSecureHardware) "secure hardware" else "software"
        }
        val origin = when (info.origin) {
            KeyProperties.ORIGIN_GENERATED -> "generated"
            KeyProperties.ORIGIN_IMPORTED -> "imported"
            KeyProperties.ORIGIN_SECURELY_IMPORTED -> "securely imported"
            else -> "origin ${info.origin}"
        }
        "$level, $origin"
    } catch (e: Exception) {
        "storage unknown (${e.javaClass.simpleName})"
    }

    /**
     * Stores the registration state. The credential alone is useless to an attacker: every server call must
     * also be signed by the hardware-bound attested key.
     */
    private fun persist(deviceId: String, credential: String, keyId: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit {
            putString("device_id", deviceId)
            putString("device_credential", credential)
            putString("provisioned_key_id", keyId)
        }
    }

    companion object {
        const val PROVISIONED_KEY_ALIAS = "chalo_provisioned_dek"
        private const val PROBE_WRAPPING_ALIAS = "chalo_probe_wrapping"
        private const val PROBE_IMPORTED_ALIAS = "chalo_probe_imported"
        private const val PREFS = "device_attestation"
    }
}
