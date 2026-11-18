package com.chalomobility.attestation.verifier

/**
 * What the backend requires before it trusts a device.
 *
 * Keep this in server-side configuration, never sent by the device. The defaults are the recommended
 * production baseline. [demoLenient] exists only so the sample can exercise the provisioning path on an
 * emulator (software attestation); it must never be used for real devices.
 */
data class AttestationPolicy(
    val expectedPackageName: String,
    /** Lowercase hex SHA-256 digests of the app signing certificate(s). Must match the attested set exactly. */
    val expectedSignerDigestsHex: Set<String>,
    val minSecurityLevel: SecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT,
    val allowedRootTypes: Set<RootType> = setOf(RootType.GOOGLE, RootType.OEM),
    val requireVerifiedBoot: Boolean = true,
    val requireDeviceLocked: Boolean = true,
    /** Minimum OS patch level as YYYYMM, or null to only report it. */
    val minOsPatchLevel: Int? = null,
    /** If true, a missing revocation list (no network and no snapshot) rejects the device. */
    val failIfRevocationUnavailable: Boolean = false,
    val requireApplicationId: Boolean = true,
    val name: String = "strict",
) {
    companion object {
        fun strict(packageName: String, signerDigestsHex: Set<String>) =
            AttestationPolicy(packageName, signerDigestsHex.map { it.lowercase() }.toSet())

        /** DEMO ONLY: accepts software attestation, unknown roots and unlocked/unverified boot. */
        fun demoLenient(packageName: String, signerDigestsHex: Set<String>) = AttestationPolicy(
            expectedPackageName = packageName,
            expectedSignerDigestsHex = signerDigestsHex.map { it.lowercase() }.toSet(),
            minSecurityLevel = SecurityLevel.SOFTWARE,
            allowedRootTypes = RootType.entries.toSet(),
            requireVerifiedBoot = false,
            requireDeviceLocked = false,
            name = "DEMO-LENIENT (not for production)",
        )
    }
}
