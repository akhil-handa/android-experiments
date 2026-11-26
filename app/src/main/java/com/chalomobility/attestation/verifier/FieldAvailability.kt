package com.chalomobility.attestation.verifier

/**
 * Explains why a field that a verifier normally expects is absent from an attestation record.
 *
 * The record omits fields silently, so without this the report just drops them and it looks like the
 * verifier forgot to print them. Reasons are inferred from the attestation version and security level;
 * where the cause cannot be known from the record alone, the text says so instead of guessing.
 */
object FieldAvailability {

    /** Attestation version that introduced vendor/boot patch levels and verifiedBootHash (Keymaster 4). */
    private const val VERSION_KEYMASTER_4 = 3

    private fun versionLabel(desc: KeyDescription) =
        "attestation version ${desc.attestationVersion} (${KmConstants.attestationVersionName(desc.attestationVersion)})"

    /** Package name, version and signer SHA-256 (tag 709), added by the Android Keystore. */
    fun appId(desc: KeyDescription): String = buildString {
        append("the device's Keystore did not include the app's package and signing-certificate digest in the record ")
        append("(${versionLabel(desc)}). ")
        if (desc.attestationVersion <= 2) {
            append("This is common on older Keymaster implementations and OEM firmware. ")
        } else {
            append("The format supports it, so the OEM firmware left it out. ")
        }
        append("The app's identity cannot be verified from this attestation.")
    }

    fun rootOfTrust(desc: KeyDescription): String =
        if (desc.attestationSecurityLevel == SecurityLevel.SOFTWARE) {
            "software attestation has no verified-boot information to report"
        } else {
            "the secure hardware did not report verified-boot state (${versionLabel(desc)})"
        }

    fun verifiedBootHash(desc: KeyDescription): String =
        if (desc.attestationVersion < VERSION_KEYMASTER_4) {
            "added in attestation version $VERSION_KEYMASTER_4 (Keymaster 4); this device uses ${versionLabel(desc)}"
        } else {
            "not reported by the secure hardware"
        }

    /** OS version and OS patch level. */
    fun osField(desc: KeyDescription): String =
        if (desc.attestationSecurityLevel == SecurityLevel.SOFTWARE) {
            "not reported by the software Keystore"
        } else {
            "not reported by the secure hardware; the bootloader may not pass it to the TEE on this device"
        }

    /** Vendor and boot patch levels. */
    fun vendorOrBootPatch(desc: KeyDescription): String =
        if (desc.attestationVersion < VERSION_KEYMASTER_4) {
            "added in attestation version $VERSION_KEYMASTER_4 (Keymaster 4); this device uses ${versionLabel(desc)}"
        } else {
            "not reported by the secure hardware; this partition may not expose a patch level on this device"
        }
}
