package com.chalomobility.experiments.attestation

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import androidx.annotation.RequiresApi
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.chalomobility.attestation.model.WrappingKeyPurpose
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.KeyDescriptionParser
import com.chalomobility.attestation.verifier.ReportFormatter
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec

/**
 * Generates attested keys in AndroidKeyStore. Works without Google Play Services.
 *
 * Two keys are attested with the same server challenge:
 * - an EC P-256 **signing** key: the device identity, used for proof of possession on every request;
 * - an RSA-2048 **key-delivery** key: WRAP_KEY for secure import (API 28+), else DECRYPT for RSA-OAEP.
 *
 * Generation falls back StrongBox → TEE and drops device-property attestation if the firmware rejects it,
 * since POS firmware varies widely in what it supports.
 */
@RequiresApi(Build.VERSION_CODES.N)
class KeyAttestationClient(private val log: AttestationLog) {

    class AttestedKey(
        val alias: String,
        val chain: List<X509Certificate>,
        val storage: String,
        val strongBox: Boolean,
        val devicePropertiesIncluded: Boolean,
    ) {
        val chainB64: List<String> get() = chain.map { Codec.b64(it.encoded) }
    }

    class AttestationUnsupportedException(message: String) : Exception(message)

    private data class Attempt(val strongBox: Boolean, val deviceProperties: Boolean)

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun generateSigningKey(challenge: ByteArray, caps: DeviceCapabilities): AttestedKey =
        generate(SIGNING_ALIAS, KeyProperties.KEY_ALGORITHM_EC, attempts(caps, allowDeviceProperties = true)) { attempt ->
            KeyGenParameterSpec.Builder(SIGNING_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .applyAttempt(attempt)
                .build()
        }

    fun generateWrappingKey(challenge: ByteArray, purpose: WrappingKeyPurpose, caps: DeviceCapabilities): AttestedKey {
        val kmPurpose = when {
            purpose == WrappingKeyPurpose.WRAP_KEY && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> KeyProperties.PURPOSE_WRAP_KEY
            else -> KeyProperties.PURPOSE_DECRYPT
        }
        return generate(WRAPPING_ALIAS, KeyProperties.KEY_ALGORITHM_RSA, attempts(caps, allowDeviceProperties = false)) { attempt ->
            KeyGenParameterSpec.Builder(WRAPPING_ALIAS, kmPurpose)
                .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                .setAttestationChallenge(challenge)
                .applyAttempt(attempt)
                .build()
        }
    }

    /** SHA256withECDSA with the attested signing key (proof of possession). */
    fun sign(payload: ByteArray): ByteArray {
        val key = keyStore.getKey(SIGNING_ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("Signing key not found; run attestation first")
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(payload)
            sign()
        }
    }

    /** Client-side, display-only parse of our own attestation. The backend never trusts this. */
    fun printAttestation(label: String, key: AttestedKey) {
        log.info("$label: alias=${key.alias}, stored in ${key.storage}" +
            (if (key.strongBox) ", StrongBox requested" else "") +
            (if (key.devicePropertiesIncluded) ", device properties attested" else ""))
        ReportFormatter.describeChain(key.chain).forEach { log.info("  $it") }
        if (key.chain.size < 2) {
            log.warn("  Only ${key.chain.size} certificate(s): this device did not produce a key attestation chain")
            return
        }
        try {
            log.info("  Attestation extension (UNVERIFIED – client-side display only):")
            ReportFormatter.describe(KeyDescriptionParser.parse(key.chain.first())).forEach { log.info("    $it") }
        } catch (e: Exception) {
            log.warn("  Could not parse attestation extension: ${e.message}")
        }
    }

    private fun attempts(caps: DeviceCapabilities, allowDeviceProperties: Boolean): List<Attempt> {
        val props = allowDeviceProperties && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val strongBoxOptions = if (caps.strongBox) listOf(true, false) else listOf(false)
        val propOptions = if (props) listOf(true, false) else listOf(false)
        return strongBoxOptions.flatMap { sb -> propOptions.map { Attempt(sb, it) } }
    }

    private fun KeyGenParameterSpec.Builder.applyAttempt(attempt: Attempt): KeyGenParameterSpec.Builder {
        if (attempt.strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true)
        if (attempt.deviceProperties && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) setDevicePropertiesAttestationIncluded(true)
        return this
    }

    private fun generate(
        alias: String,
        algorithm: String,
        attempts: List<Attempt>,
        spec: (Attempt) -> KeyGenParameterSpec,
    ): AttestedKey {
        var lastError: Exception? = null
        for (attempt in attempts) {
            keyStore.deleteEntry(alias)
            try {
                val started = System.currentTimeMillis()
                KeyPairGenerator.getInstance(algorithm, ANDROID_KEYSTORE).run {
                    initialize(spec(attempt))
                    generateKeyPair()
                }
                val chain = keyStore.getCertificateChain(alias)?.map { it as X509Certificate }.orEmpty()
                log.ok(
                    "Generated $algorithm key '$alias' in ${System.currentTimeMillis() - started} ms " +
                        "(StrongBox=${attempt.strongBox}, deviceProps=${attempt.deviceProperties}), chain length ${chain.size}",
                )
                return AttestedKey(alias, chain, storageOf(alias), attempt.strongBox, attempt.deviceProperties)
            } catch (e: Exception) {
                // StrongBoxUnavailableException, ProviderException (ID attestation unsupported), etc.
                // Caught generically because StrongBoxUnavailableException doesn't exist below API 28.
                lastError = e
                log.warn(
                    "Key generation (StrongBox=${attempt.strongBox}, deviceProps=${attempt.deviceProperties}) failed: " +
                        "${e.javaClass.simpleName}: ${e.message}",
                )
            }
        }
        keyStore.deleteEntry(alias)
        throw AttestationUnsupportedException(
            "Could not generate an attested $algorithm key: ${lastError?.javaClass?.simpleName}: ${lastError?.message}",
        )
    }

    @Suppress("DEPRECATION")
    private fun storageOf(alias: String): String = try {
        val key = keyStore.getKey(alias, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "secure hardware (unknown type)"
                else -> "unknown"
            }
        } else {
            if (info.isInsideSecureHardware) "secure hardware" else "software"
        }
    } catch (e: Exception) {
        "unknown (${e.javaClass.simpleName})"
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val SIGNING_ALIAS = "chalo_device_identity"
        const val WRAPPING_ALIAS = "chalo_device_key_delivery"
    }
}
