package com.chalomobility.attestation.verifier

/*
 * Typed view of the Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
 * Schema: https://source.android.com/docs/security/features/keystore/attestation
 */

enum class SecurityLevel(val asn1: Int) {
    SOFTWARE(0),
    TRUSTED_ENVIRONMENT(1),
    STRONGBOX(2),
    ;

    companion object {
        fun from(value: Int): SecurityLevel =
            entries.firstOrNull { it.asn1 == value } ?: throw AttestationParseException("Unknown security level $value")
    }
}

enum class VerifiedBootState(val asn1: Int) {
    VERIFIED(0),
    SELF_SIGNED(1),
    UNVERIFIED(2),
    FAILED(3),
    ;

    companion object {
        fun from(value: Int): VerifiedBootState =
            entries.firstOrNull { it.asn1 == value } ?: throw AttestationParseException("Unknown verified boot state $value")
    }
}

/** Keymaster/KeyMint constant values used in the attestation record. */
object KmConstants {
    const val PURPOSE_ENCRYPT = 0
    const val PURPOSE_DECRYPT = 1
    const val PURPOSE_SIGN = 2
    const val PURPOSE_VERIFY = 3
    const val PURPOSE_WRAP_KEY = 5
    const val PURPOSE_AGREE_KEY = 6
    const val PURPOSE_ATTEST_KEY = 7

    const val ALGORITHM_RSA = 1
    const val ALGORITHM_EC = 3
    const val ALGORITHM_AES = 32
    const val ALGORITHM_HMAC = 128

    const val ORIGIN_GENERATED = 0
    const val ORIGIN_DERIVED = 1
    const val ORIGIN_IMPORTED = 2
    const val ORIGIN_SECURELY_IMPORTED = 4

    fun purposeName(p: Int) = when (p) {
        PURPOSE_ENCRYPT -> "ENCRYPT"; PURPOSE_DECRYPT -> "DECRYPT"; PURPOSE_SIGN -> "SIGN"
        PURPOSE_VERIFY -> "VERIFY"; PURPOSE_WRAP_KEY -> "WRAP_KEY"; PURPOSE_AGREE_KEY -> "AGREE_KEY"
        PURPOSE_ATTEST_KEY -> "ATTEST_KEY"; else -> "UNKNOWN($p)"
    }

    fun algorithmName(a: Int?) = when (a) {
        null -> "-"; ALGORITHM_RSA -> "RSA"; ALGORITHM_EC -> "EC"; ALGORITHM_AES -> "AES"
        ALGORITHM_HMAC -> "HMAC"; else -> "UNKNOWN($a)"
    }

    fun digestName(d: Int) = when (d) {
        0 -> "NONE"; 1 -> "MD5"; 2 -> "SHA1"; 3 -> "SHA-224"; 4 -> "SHA-256"; 5 -> "SHA-384"; 6 -> "SHA-512"
        else -> "UNKNOWN($d)"
    }

    fun paddingName(p: Int) = when (p) {
        1 -> "NONE"; 2 -> "RSA_OAEP"; 3 -> "RSA_PSS"; 4 -> "RSA_PKCS1_ENCRYPT"; 5 -> "RSA_PKCS1_SIGN"
        64 -> "PKCS7"; else -> "UNKNOWN($p)"
    }

    fun curveName(c: Int?) = when (c) {
        null -> "-"; 0 -> "P-224"; 1 -> "P-256"; 2 -> "P-384"; 3 -> "P-521"; 4 -> "CURVE_25519"
        else -> "UNKNOWN($c)"
    }

    fun originName(o: Int?) = when (o) {
        null -> "-"; ORIGIN_GENERATED -> "GENERATED"; ORIGIN_DERIVED -> "DERIVED"; ORIGIN_IMPORTED -> "IMPORTED"
        ORIGIN_SECURELY_IMPORTED -> "SECURELY_IMPORTED"; else -> "UNKNOWN($o)"
    }

    /** Maps the attestation version to the Keymaster/KeyMint generation that produced it. */
    fun attestationVersionName(v: Int) = when (v) {
        1 -> "Keymaster 2"; 2 -> "Keymaster 3"; 3 -> "Keymaster 4"; 4 -> "Keymaster 4.1"
        100 -> "KeyMint 1"; 200 -> "KeyMint 2"; 300 -> "KeyMint 3"; 400 -> "KeyMint 4"
        else -> "unknown"
    }
}

class RootOfTrust(
    val verifiedBootKey: ByteArray,
    val deviceLocked: Boolean,
    val verifiedBootState: VerifiedBootState,
    /** Present from attestation version 3 onwards. */
    val verifiedBootHash: ByteArray?,
)

class AttestationPackageInfo(val packageName: String, val version: Long)

class AttestationApplicationId(
    val packageInfos: List<AttestationPackageInfo>,
    /** SHA-256 digests of the app's signing certificates. */
    val signatureDigests: List<ByteArray>,
)

class AuthorizationList(
    val purposes: Set<Int> = emptySet(),
    val algorithm: Int? = null,
    val keySize: Int? = null,
    val digests: Set<Int> = emptySet(),
    val paddings: Set<Int> = emptySet(),
    val ecCurve: Int? = null,
    val rsaPublicExponent: Long? = null,
    val rollbackResistance: Boolean = false,
    val noAuthRequired: Boolean = false,
    val creationDateTime: Long? = null,
    val origin: Int? = null,
    val rootOfTrust: RootOfTrust? = null,
    /** e.g. 110000 for Android 11. */
    val osVersion: Int? = null,
    /** YYYYMM */
    val osPatchLevel: Int? = null,
    val attestationApplicationId: AttestationApplicationId? = null,
    val idBrand: String? = null,
    val idDevice: String? = null,
    val idProduct: String? = null,
    val idSerial: String? = null,
    val idImei: String? = null,
    val idMeid: String? = null,
    val idManufacturer: String? = null,
    val idModel: String? = null,
    /** YYYYMMDD (some devices report YYYYMM). */
    val vendorPatchLevel: Int? = null,
    /** YYYYMMDD (some devices report YYYYMM). */
    val bootPatchLevel: Int? = null,
    val deviceUniqueAttestation: Boolean = false,
    /** Tags present in the record that this parser does not interpret (kept for diagnostics). */
    val unknownTags: List<Int> = emptyList(),
)

class KeyDescription(
    val attestationVersion: Int,
    val attestationSecurityLevel: SecurityLevel,
    val keymasterVersion: Int,
    val keymasterSecurityLevel: SecurityLevel,
    val attestationChallenge: ByteArray,
    val uniqueId: ByteArray,
    val softwareEnforced: AuthorizationList,
    val hardwareEnforced: AuthorizationList,
) {
    /**
     * The list the attesting environment actually enforces. For hardware-backed keys the key properties,
     * root of trust and patch levels live in [hardwareEnforced]; for software attestation everything is in
     * [softwareEnforced] (and is not trustworthy).
     */
    val enforced: AuthorizationList
        get() = if (attestationSecurityLevel == SecurityLevel.SOFTWARE) softwareEnforced else hardwareEnforced

    /** Looks a value up in the enforced list first, then in the software list. */
    fun <T> anyList(selector: (AuthorizationList) -> T?): T? = selector(enforced) ?: selector(softwareEnforced)
}

class AttestationParseException(message: String, cause: Throwable? = null) : Exception(message, cause)
