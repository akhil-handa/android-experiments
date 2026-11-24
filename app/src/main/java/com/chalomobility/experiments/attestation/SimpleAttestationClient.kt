package com.chalomobility.experiments.attestation

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.chalomobility.attestation.simple.SimpleAttestationRequest
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.KeyDescriptionParser
import java.security.InvalidAlgorithmParameterException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/** Result of asking AndroidKeyStore for an attestation. */
sealed class AttestationOutcome {
    /** Everything the backend needs, plus where the key ended up (informational only). */
    class Ready(val request: SimpleAttestationRequest, val keyStorage: String) : AttestationOutcome()

    /** The device could not produce attestation data. [step] says where it stopped, [reason] why. */
    class Failed(val step: String, val reason: String, val technicalDetail: String?) : AttestationOutcome()
}

/**
 * Minimal hardware key attestation client: generate an EC key in AndroidKeyStore with the server's
 * challenge and return its certificate chain. Works without Google Play Services.
 *
 * The private key never leaves secure hardware; only the certificate chain (the proof) is sent.
 */
class SimpleAttestationClient {

    fun createAttestation(challengeId: String, challenge: ByteArray): AttestationOutcome {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return AttestationOutcome.Failed(
                "Check Android version",
                "Key attestation needs Android 7.0 (API 24) or newer; this device runs API ${Build.VERSION.SDK_INT}.",
                null,
            )
        }

        val keyStore = try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        } catch (e: Exception) {
            return AttestationOutcome.Failed("Open AndroidKeyStore", "The Android Keystore is not available on this device.", causes(e))
        }

        keyStore.deleteEntry(KEY_ALIAS)
        try {
            val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge) // requests the attestation certificate chain
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                initialize(spec)
                generateKeyPair()
            }
        } catch (e: InvalidAlgorithmParameterException) {
            return AttestationOutcome.Failed(
                "Generate attested key",
                "The Keystore rejected the key parameters (EC P-256 with an attestation challenge).",
                causes(e),
            )
        } catch (e: ProviderException) {
            val attestationStep = e.message?.contains("attestation", ignoreCase = true) == true
            return AttestationOutcome.Failed(
                "Generate attested key",
                if (attestationStep) {
                    "The Keystore created the key but could not attest it. This usually means the device has no " +
                        "factory-provisioned attestation keys, which is common on POS firmware without Google " +
                        "Play Services. Ask the device vendor whether hardware attestation is supported on this model."
                } else {
                    "The Keystore failed to generate the key."
                },
                causes(e),
            )
        } catch (e: Exception) {
            return AttestationOutcome.Failed("Generate attested key", "Key generation failed unexpectedly.", causes(e))
        }

        val chain = try {
            keyStore.getCertificateChain(KEY_ALIAS)?.map { it as X509Certificate }
        } catch (e: Exception) {
            return AttestationOutcome.Failed("Read certificate chain", "Could not read the key's certificate chain.", causes(e))
        }
        when {
            chain.isNullOrEmpty() -> return AttestationOutcome.Failed(
                "Read certificate chain", "The Keystore returned no certificate chain for the key.", null,
            )
            chain.size == 1 -> return AttestationOutcome.Failed(
                "Read certificate chain",
                "Only a self-signed certificate was returned, so this device's Keystore does not support key attestation.",
                "subject=${chain[0].subjectX500Principal.name}",
            )
            !KeyDescriptionParser.hasAttestationExtension(chain[0]) -> return AttestationOutcome.Failed(
                "Read certificate chain",
                "The leaf certificate has no attestation record (extension ${KeyDescriptionParser.KEY_DESCRIPTION_OID}).",
                null,
            )
        }

        val request = SimpleAttestationRequest(
            challengeId = challengeId,
            certificateChainB64 = chain.map { Codec.b64(it.encoded) },
            keyAlias = KEY_ALIAS,
            manufacturer = Build.MANUFACTURER.orEmpty(),
            model = Build.MODEL.orEmpty(),
            sdkInt = Build.VERSION.SDK_INT,
            osRelease = Build.VERSION.RELEASE.orEmpty(),
        )
        return AttestationOutcome.Ready(request, storageOf(keyStore))
    }

    @Suppress("DEPRECATION")
    private fun storageOf(keyStore: KeyStore): String = try {
        val key = keyStore.getKey(KEY_ALIAS, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "secure hardware"
            }
        } else {
            if (info.isInsideSecureHardware) "secure hardware" else "software"
        }
    } catch (e: Exception) {
        "unknown"
    }

    /** The Keymaster error is usually in the cause chain, hidden behind the top-level message. */
    private fun causes(e: Throwable): String {
        val parts = ArrayList<String>()
        var current: Throwable? = e
        while (current != null && parts.size < 5) {
            parts += "${current.javaClass.simpleName}: ${current.message}"
            current = current.cause?.takeIf { it !== current }
        }
        return parts.joinToString(" ← caused by ")
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "attested_key"
    }
}
