package com.chalomobility.attestation.verifier

import com.chalomobility.attestation.model.Verdict
import com.chalomobility.attestation.model.WrappingKeyPurpose
import java.security.MessageDigest

/** One verification step. Only failed [required] checks reject the device; the rest are reported as warnings. */
class Check(val name: String, val passed: Boolean, val detail: String, val required: Boolean = true) {
    val label: String get() = when {
        passed -> "PASS"
        required -> "FAIL"
        else -> "WARN"
    }
}

enum class KeyRole { SIGNING, WRAPPING }

class KeyVerification(
    val role: KeyRole,
    val chain: ChainValidationResult,
    val description: KeyDescription?,
    val checks: List<Check>,
)

class VerificationReport(
    val policyName: String,
    val keys: List<KeyVerification>,
    val registrationChecks: List<Check>,
) {
    val allChecks: List<Check> get() = keys.flatMap { it.checks } + registrationChecks

    val verdict: Verdict get() = if (allChecks.any { it.required && !it.passed }) Verdict.REJECTED else Verdict.TRUSTED

    val failureReasons: List<String>
        get() = allChecks.filter { it.required && !it.passed }.map { "${it.name}: ${it.detail}" }

    /** Weakest security level across the attested keys. */
    val trustTier: String?
        get() = keys.mapNotNull { it.description?.attestationSecurityLevel }.minByOrNull { it.asn1 }?.let {
            when (it) {
                SecurityLevel.STRONGBOX -> "STRONGBOX"
                SecurityLevel.TRUSTED_ENVIRONMENT -> "TEE"
                SecurityLevel.SOFTWARE -> "SOFTWARE"
            }
        }

    fun prettyPrint(): String = ReportFormatter.formatReport(this)
}

/**
 * Applies [AttestationPolicy] to attested key chains. Stateless; challenge bookkeeping and
 * proof-of-possession checks live in the server, which owns the request.
 */
class AttestationVerifier(
    private val policy: AttestationPolicy,
    private val anchors: TrustAnchors,
    private val revocation: RevocationChecker,
    time: TimeSource = TimeSource.SYSTEM,
) {
    private val chainValidator = CertChainValidator(anchors, time)

    val policyName: String get() = policy.name

    /**
     * @param expectedChallenge the nonce issued for this registration, or null if the challenge itself was
     *   invalid (verification still runs so the report stays useful, but the challenge check fails).
     */
    fun verifyKey(
        role: KeyRole,
        chainDer: List<ByteArray>,
        expectedChallenge: ByteArray?,
        declaredWrappingPurpose: WrappingKeyPurpose? = null,
    ): KeyVerification {
        val checks = ArrayList<Check>()
        val chain = chainValidator.validate(chainDer)

        checks += Check(
            "Certificate chain",
            chain.signaturesValid,
            if (chain.signaturesValid) "${chain.certificates.size} certificates, signatures and linkage OK"
            else chain.errors.joinToString("; "),
        )
        chain.warnings.forEach { checks += Check("Certificate validity", false, it, required = false) }

        checks += Check(
            "Trusted root",
            chain.rootType in policy.allowedRootTypes,
            "${chain.rootType} – ${chain.rootName}" +
                if (chain.rootType !in policy.allowedRootTypes) " (allowed: ${policy.allowedRootTypes.joinToString()})" else "",
        )

        if (chain.certificates.isNotEmpty()) {
            val rev = revocation.check(chain.certificates)
            when {
                !rev.listAvailable -> checks += Check(
                    "Revocation status", false, rev.note ?: "Status list unavailable",
                    required = policy.failIfRevocationUnavailable,
                )
                rev.revoked.isNotEmpty() -> checks += Check(
                    "Revocation status", false,
                    rev.revoked.joinToString { (serial, e) -> "serial $serial ${e.status}/${e.reason ?: "-"}" } + " (source: ${rev.source})",
                )
                else -> checks += Check(
                    "Revocation status", true,
                    "No certificate revoked (source: ${rev.source})" + (rev.note?.let { " – $it" } ?: ""),
                )
            }
            if (chain.rootType == RootType.OEM) {
                checks += Check(
                    "OEM revocation", false,
                    "Google's status list does not cover OEM roots; check the vendor's revocation mechanism",
                    required = false,
                )
            }
        }

        val leaf = chain.leaf
        val description = try {
            leaf?.let { KeyDescriptionParser.parse(it) }
                ?: throw AttestationParseException("No leaf certificate")
        } catch (e: AttestationParseException) {
            checks += Check("Attestation extension", false, e.message ?: "unparseable")
            return KeyVerification(role, chain, null, checks)
        }
        checks += Check(
            "Attestation extension", true,
            "version ${description.attestationVersion} (${KmConstants.attestationVersionName(description.attestationVersion)})",
        )

        checks += Check(
            "Challenge",
            expectedChallenge != null && MessageDigest.isEqual(description.attestationChallenge, expectedChallenge),
            if (expectedChallenge == null) "No valid challenge for this request"
            else if (MessageDigest.isEqual(description.attestationChallenge, expectedChallenge)) "Attested challenge matches the issued nonce"
            else "Attested challenge does not match the issued nonce",
        )

        checks += levelCheck("Attestation security level", description.attestationSecurityLevel)
        checks += levelCheck("Keymaster/KeyMint security level", description.keymasterSecurityLevel)

        val enforced = description.enforced
        checks += Check(
            "Key origin",
            enforced.origin == KmConstants.ORIGIN_GENERATED,
            "origin=${KmConstants.originName(enforced.origin)} (must be GENERATED inside the keystore)",
        )

        checks += keyPropertiesCheck(role, enforced, declaredWrappingPurpose)

        val rot = enforced.rootOfTrust
        if (rot == null) {
            checks += Check("Root of trust", false, "RootOfTrust missing from the enforced authorization list")
        } else {
            checks += Check(
                "Verified boot",
                !policy.requireVerifiedBoot || rot.verifiedBootState == VerifiedBootState.VERIFIED,
                "verifiedBootState=${rot.verifiedBootState}",
                required = policy.requireVerifiedBoot,
            )
            checks += Check(
                "Bootloader locked",
                !policy.requireDeviceLocked || rot.deviceLocked,
                "deviceLocked=${rot.deviceLocked}",
                required = policy.requireDeviceLocked,
            )
        }

        val patch = enforced.osPatchLevel
        val minPatch = policy.minOsPatchLevel
        checks += Check(
            "OS patch level",
            minPatch == null || (patch != null && patch >= minPatch),
            "osPatchLevel=${patch ?: "absent"}" + (minPatch?.let { " (minimum $it)" } ?: " (no minimum configured)"),
            required = minPatch != null,
        )

        checks += applicationIdCheck(description)

        return KeyVerification(role, chain, description, checks)
    }

    /**
     * Checks that both keys were attested by the same device / boot state.
     * The boot state must match. A root mismatch is only a warning: a StrongBox key and a TEE key may
     * legitimately chain to different (individually trusted) OEM roots.
     */
    fun crossCheck(signing: KeyVerification, wrapping: KeyVerification): List<Check> {
        val rootA = signing.chain.certificates.lastOrNull()?.publicKey?.encoded
        val rootB = wrapping.chain.certificates.lastOrNull()?.publicKey?.encoded
        val rotA = signing.description?.enforced?.rootOfTrust
        val rotB = wrapping.description?.enforced?.rootOfTrust
        val problems = ArrayList<String>()
        if (rotA == null || rotB == null) {
            problems += "root of trust missing"
        } else {
            if (!rotA.verifiedBootKey.contentEquals(rotB.verifiedBootKey)) problems += "verifiedBootKey differs"
            val hashA = rotA.verifiedBootHash
            val hashB = rotB.verifiedBootHash
            if (hashA != null && hashB != null && !hashA.contentEquals(hashB)) problems += "verifiedBootHash differs"
        }
        val sameRoot = rootA != null && rootB != null && rootA.contentEquals(rootB)
        return listOf(
            Check(
                "Same device for both keys",
                problems.isEmpty(),
                if (problems.isEmpty()) "Same verified boot key/hash" else problems.joinToString("; "),
            ),
            Check(
                "Same attestation root for both keys",
                sameRoot,
                if (sameRoot) "Both chains end in the same root"
                else "Chains end in different roots (expected only for StrongBox + TEE mixes on OEM roots)",
                required = false,
            ),
        )
    }

    private fun levelCheck(name: String, level: SecurityLevel) = Check(
        name,
        level.asn1 >= policy.minSecurityLevel.asn1,
        "$level (minimum ${policy.minSecurityLevel})",
    )

    private fun keyPropertiesCheck(role: KeyRole, list: AuthorizationList, declared: WrappingKeyPurpose?): Check {
        val purposes = list.purposes.joinToString { KmConstants.purposeName(it) }
        val algorithm = KmConstants.algorithmName(list.algorithm)
        return when (role) {
            KeyRole.SIGNING -> Check(
                "Key properties",
                list.algorithm == KmConstants.ALGORITHM_EC && KmConstants.PURPOSE_SIGN in list.purposes,
                "algorithm=$algorithm curve=${KmConstants.curveName(list.ecCurve)} purposes=[$purposes] (expected EC + SIGN)",
            )
            KeyRole.WRAPPING -> {
                val expectedPurpose = when (declared) {
                    WrappingKeyPurpose.WRAP_KEY -> KmConstants.PURPOSE_WRAP_KEY
                    else -> KmConstants.PURPOSE_DECRYPT
                }
                Check(
                    "Key properties",
                    list.algorithm == KmConstants.ALGORITHM_RSA && expectedPurpose in list.purposes,
                    "algorithm=$algorithm size=${list.keySize ?: "-"} purposes=[$purposes] " +
                        "(expected RSA + ${KmConstants.purposeName(expectedPurpose)})",
                )
            }
        }
    }

    private fun applicationIdCheck(description: KeyDescription): Check {
        // attestationApplicationId is filled in by Android (keystore service), so it is always in softwareEnforced.
        val appId = description.anyList { it.attestationApplicationId }
            ?: return Check("App identity", !policy.requireApplicationId, "attestationApplicationId absent", policy.requireApplicationId)
        val packages = appId.packageInfos.map { it.packageName }
        val digests = appId.signatureDigests.map { Codec.hex(it) }.toSet()
        val packageOk = policy.expectedPackageName in packages
        val signerOk = digests == policy.expectedSignerDigestsHex
        val detail = buildString {
            append("packages=").append(packages)
            if (!packageOk) append(" (expected ${policy.expectedPackageName})")
            append(", signer SHA-256=").append(digests.map { Codec.mask(it, 8) })
            if (!signerOk) append(" (expected ${policy.expectedSignerDigestsHex.map { Codec.mask(it, 8) }})")
        }
        return Check("App identity", packageOk && signerOk, detail)
    }
}
