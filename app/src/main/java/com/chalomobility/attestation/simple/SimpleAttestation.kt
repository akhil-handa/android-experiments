package com.chalomobility.attestation.simple

import com.chalomobility.attestation.verifier.ChallengeStore
import com.chalomobility.attestation.verifier.Check
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.FieldAvailability
import com.chalomobility.attestation.verifier.KeyDescription
import com.chalomobility.attestation.verifier.KeyDescriptionParser
import com.chalomobility.attestation.verifier.ReportFormatter
import com.chalomobility.attestation.verifier.RevocationChecker
import com.chalomobility.attestation.verifier.RootType
import com.chalomobility.attestation.verifier.SecurityLevel
import com.chalomobility.attestation.verifier.TimeSource
import com.chalomobility.attestation.verifier.TrustAnchors
import com.chalomobility.attestation.verifier.VerifiedBootState
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/*
 * Simple hardware key attestation flow, as described in
 * "Android Hardware Key Attestation Explained for Secure Apps" (ProAndroidDev):
 *
 *   server nonce → device generates an attested EC key → device sends the Base64 certificate chain →
 *   backend (1) validates the chain up to a trusted root and (2) parses the attestation record and
 *   evaluates the device state.
 *
 * The two evaluations run independently, so each shows its own pass/fail and reasons. The device is
 * trusted only if both pass: device-state values are only authentic when the chain that signs them is valid.
 */

/** Backend's answer to a challenge request: a single-use nonce for setAttestationChallenge. */
data class ChallengeResponse(
    val challengeId: String,
    val nonceB64: String,
    val expiresAtEpochMs: Long,
)

/** What the device sends: the attestation certificate chain (leaf first) plus descriptive, untrusted device info. */
data class SimpleAttestationRequest(
    val challengeId: String,
    val certificateChainB64: List<String>,
    val keyAlias: String,
    val manufacturer: String,
    val model: String,
    val sdkInt: Int,
    val osRelease: String,
)

class Evaluation(val title: String, val checks: List<Check>) {
    val passed: Boolean get() = checks.none { it.required && !it.passed }
    val failureReasons: List<String> get() = checks.filter { it.required && !it.passed }.map { "${it.name}: ${it.detail}" }
}

class SimpleVerificationResult(
    /** Everything the backend received and decoded, for display. */
    val received: List<String>,
    val chain: Evaluation,
    val deviceState: Evaluation,
) {
    val trusted: Boolean get() = chain.passed && deviceState.passed
}

/**
 * Mock backend for the simple flow. Same contract a real service would expose:
 * `issueChallenge()` → `verify(request)`. Not a security boundary; in production this runs server-side.
 */
class SimpleAttestationBackend(
    private val anchors: TrustAnchors = TrustAnchors.loadDefault(),
    private val revocation: RevocationChecker = RevocationChecker(),
    /** YYYYMM. The article's example policy is 202501. */
    private val minOsPatchLevel: Int = 202501,
    private val time: TimeSource = TimeSource.SYSTEM,
    private val logger: (String) -> Unit = { println(it) },
) {
    private val challenges = ChallengeStore(time)

    fun issueChallenge(): ChallengeResponse {
        val issued = challenges.issue()
        logger("[backend] Issued challenge ${issued.challengeId} (${issued.nonce.size}-byte nonce, single use)")
        return ChallengeResponse(issued.challengeId, Codec.b64(issued.nonce), issued.expiresAtMillis)
    }

    fun verify(request: SimpleAttestationRequest): SimpleVerificationResult {
        val nonce = when (val c = challenges.consume(request.challengeId)) {
            is ChallengeStore.Consumed.Ok -> c.nonce
            is ChallengeStore.Consumed.Failed -> null.also { logger("[backend] Challenge ${request.challengeId}: ${c.reason}") }
        }

        val certs: List<X509Certificate>? = try {
            val factory = CertificateFactory.getInstance("X.509")
            request.certificateChainB64.map {
                factory.generateCertificate(ByteArrayInputStream(Codec.unb64(it))) as X509Certificate
            }
        } catch (e: Exception) {
            null
        }

        val record: KeyDescription? = certs?.firstOrNull()?.let { leaf ->
            try {
                KeyDescriptionParser.parse(leaf)
            } catch (e: Exception) {
                null
            }
        }

        val received = describeReceived(request, certs, record)
        val chain = evaluateChain(certs)
        val deviceState = evaluateDeviceState(certs, nonce)

        val result = SimpleVerificationResult(received, chain, deviceState)
        logger(format(result))
        return result
    }

    // ── What was received ─────────────────────────────────────────────────────

    private fun describeReceived(
        request: SimpleAttestationRequest,
        certs: List<X509Certificate>?,
        record: KeyDescription?,
    ): List<String> = buildList {
        add("challengeId : ${request.challengeId}")
        add("keyAlias    : ${request.keyAlias}")
        add("device      : ${request.manufacturer} ${request.model} (Android ${request.osRelease}, API ${request.sdkInt}) – self-reported, untrusted")
        add("chain       : ${request.certificateChainB64.size} certificate(s), Base64 DER")
        if (certs == null) {
            add("✖ Certificates could not be decoded")
            return@buildList
        }
        ReportFormatter.describeChain(certs).forEach { add(it) }
        if (record != null) {
            add("Attestation record (leaf extension ${KeyDescriptionParser.KEY_DESCRIPTION_OID}):")
            ReportFormatter.describe(record).forEach { add("  $it") }
        } else {
            add("Attestation record: not present or unparseable in the leaf certificate")
        }
    }

    // ── Evaluation 1: certificate chain ───────────────────────────────────────

    private fun evaluateChain(certs: List<X509Certificate>?): Evaluation {
        val title = "Certificate chain verification"
        if (certs == null) return Evaluation(title, listOf(Check("Decode certificates", false, "Not valid Base64 DER X.509")))
        val checks = ArrayList<Check>()

        checks += Check(
            "Chain length", certs.size >= 2,
            if (certs.size >= 2) "${certs.size} certificates (leaf → … → root)"
            else "${certs.size} certificate(s): no attestation chain (self-signed key certificate only)",
        )
        if (certs.isEmpty()) return Evaluation(title, checks)

        fun label(i: Int) = when (i) {
            0 -> "leaf"
            certs.lastIndex -> "root"
            else -> "intermediate[$i]"
        }

        for (i in 0 until certs.size - 1) {
            val cert = certs[i]
            val issuer = certs[i + 1]
            val sigOk = try {
                cert.verify(issuer.publicKey); true
            } catch (e: Exception) {
                false
            }
            val nameOk = cert.issuerX500Principal == issuer.subjectX500Principal
            checks += Check(
                "Signature ${label(i)} ← ${label(i + 1)}",
                sigOk && nameOk,
                when {
                    sigOk && nameOk -> "Signed by the next certificate; issuer/subject names match"
                    !sigOk -> "Signature does not verify with the next certificate's public key"
                    else -> "Issuer name does not match the next certificate's subject"
                },
            )
        }

        val root = certs.last()
        val selfSigned = try {
            root.verify(root.publicKey); true
        } catch (e: Exception) {
            false
        }
        checks += Check("Root is self-signed", selfSigned, if (selfSigned) "Root signature verifies with its own key" else "Root is not self-signed")

        val now = Date(time.nowMillis())
        certs.forEachIndexed { i, cert ->
            val valid = try {
                cert.checkValidity(now); true
            } catch (e: Exception) {
                false
            }
            if (!valid) {
                // Leaf validity dates are unreliable on many devices (wrong clock at key creation), so only warn.
                checks += Check(
                    "Validity ${label(i)}", false, "Outside ${cert.notBefore} – ${cert.notAfter}",
                    required = i != 0,
                )
            }
        }
        if (checks.none { it.name.startsWith("Validity") }) checks += Check("Validity", true, "All certificates within their validity period")

        val nonCa = (1 until certs.size).filter { certs[it].basicConstraints < 0 }
        checks += Check(
            "CA certificates", nonCa.isEmpty(),
            if (nonCa.isEmpty()) "Every issuing certificate is a CA" else "Not a CA: ${nonCa.joinToString { label(it) }}",
        )

        val match = anchors.classify(root)
        checks += Check(
            "Trusted root",
            match.type == RootType.GOOGLE || match.type == RootType.OEM,
            when (match.type) {
                RootType.GOOGLE -> "Google Hardware Attestation Root (${match.name})"
                RootType.OEM -> "Configured OEM root (${match.name})"
                RootType.SOFTWARE -> "Software attestation root – emulator or software-only keystore"
                RootType.UNKNOWN -> "Root not in trust store: ${match.name} (OEM root? add it after verifying with the vendor)"
            },
        )

        val rev = revocation.check(certs)
        checks += when {
            !rev.listAvailable -> Check("Revocation", false, rev.note ?: "Revocation list unavailable", required = false)
            rev.revoked.isNotEmpty() -> Check(
                "Revocation", false,
                "Revoked: " + rev.revoked.joinToString { (serial, e) -> "$serial (${e.reason ?: e.status})" } + " [${rev.source}]",
            )
            else -> Check("Revocation", true, "No certificate on Google's revocation list [${rev.source}]")
        }
        return Evaluation(title, checks)
    }

    // ── Evaluation 2: attestation record → device state ──────────────────────

    private fun evaluateDeviceState(certs: List<X509Certificate>?, nonce: ByteArray?): Evaluation {
        val title = "Attestation record & device state"
        val leaf = certs?.firstOrNull()
            ?: return Evaluation(title, listOf(Check("Attestation record", false, "No leaf certificate received")))
        val record = try {
            KeyDescriptionParser.parse(leaf)
        } catch (e: Exception) {
            return Evaluation(title, listOf(Check("Attestation record", false, e.message ?: "Unparseable attestation extension")))
        }
        val checks = ArrayList<Check>()
        checks += Check(
            "Attestation record", true,
            "Parsed (attestation version ${record.attestationVersion}); values are authentic only if the chain passes",
        )

        checks += Check(
            "Challenge",
            nonce != null && MessageDigest.isEqual(record.attestationChallenge, nonce),
            when {
                nonce == null -> "Challenge id unknown, expired or already used (replay?)"
                MessageDigest.isEqual(record.attestationChallenge, nonce) -> "Matches the nonce issued by the backend"
                else -> "Does not match the issued nonce (replay or wrong challenge)"
            },
        )

        val level = record.attestationSecurityLevel
        checks += Check(
            "Security level",
            level == SecurityLevel.TRUSTED_ENVIRONMENT || level == SecurityLevel.STRONGBOX,
            when (level) {
                SecurityLevel.STRONGBOX -> "STRONGBOX – key generated in a dedicated secure element"
                SecurityLevel.TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT – key generated in the TEE"
                SecurityLevel.SOFTWARE -> "SOFTWARE – key not generated in secure hardware"
            },
        )

        val rot = record.enforced.rootOfTrust
        if (rot == null) {
            checks += Check("Verified boot", false, "RootOfTrust missing from the attestation record")
            checks += Check("Bootloader locked", false, "RootOfTrust missing from the attestation record")
        } else {
            checks += Check(
                "Verified boot", rot.verifiedBootState == VerifiedBootState.VERIFIED,
                when (rot.verifiedBootState) {
                    VerifiedBootState.VERIFIED -> "VERIFIED – boot chain signed by the OEM key"
                    VerifiedBootState.SELF_SIGNED -> "SELF_SIGNED – custom OS signed with a user key"
                    VerifiedBootState.UNVERIFIED -> "UNVERIFIED – modified or unlocked boot image"
                    VerifiedBootState.FAILED -> "FAILED – verification failed"
                },
            )
            checks += Check(
                "Bootloader locked", rot.deviceLocked,
                if (rot.deviceLocked) "deviceLocked=true" else "deviceLocked=false – bootloader unlocked (rooting possible)",
            )
        }

        val patch = record.enforced.osPatchLevel
        checks += Check(
            "OS patch level",
            patch != null && patch >= minOsPatchLevel,
            if (patch == null) "osPatchLevel not attested (minimum $minOsPatchLevel)"
            else "$patch ${if (patch >= minOsPatchLevel) "≥" else "<"} required $minOsPatchLevel",
        )

        // Informational: this backend has no expected package/signer to compare against, so a missing
        // app identity is a warning, not a failure. A production backend should compare and require it.
        val app = record.anyList { it.attestationApplicationId }
        checks += if (app == null) {
            Check("App identity", false, "Not attested: ${FieldAvailability.appId(record)}", required = false)
        } else {
            Check(
                "App identity", true,
                "${app.packageInfos.joinToString { it.packageName }.ifEmpty { "no package" }}, " +
                    "${app.signatureDigests.size} signer digest(s) attested",
            )
        }
        return Evaluation(title, checks)
    }

    private fun format(result: SimpleVerificationResult): String = buildString {
        appendLine("══════ MOCK BACKEND: SIMPLE ATTESTATION ══════")
        appendLine("Received:")
        result.received.forEach { appendLine("  $it") }
        for (e in listOf(result.chain, result.deviceState)) {
            appendLine("${e.title}: ${if (e.passed) "PASS" else "FAIL"}")
            e.checks.forEach { appendLine("  [${it.label}] ${it.name}: ${it.detail}") }
        }
        append("VERDICT: ${if (result.trusted) "TRUSTED" else "NOT TRUSTED"}")
    }
}
