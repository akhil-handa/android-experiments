package com.chalomobility.attestation.verifier

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import java.math.BigInteger
import java.security.cert.X509Certificate

/**
 * Parses the Android Key Attestation extension with Bouncy Castle's ASN.1 classes.
 *
 * The parser is strict: a malformed security-relevant field throws [AttestationParseException] rather than
 * being silently skipped, so the verifier fails closed. Tags that are not interpreted are only recorded.
 */
object KeyDescriptionParser {

    const val KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"

    // AuthorizationList tags (Keymaster tag number without the type bits).
    private const val TAG_PURPOSE = 1
    private const val TAG_ALGORITHM = 2
    private const val TAG_KEY_SIZE = 3
    private const val TAG_DIGEST = 5
    private const val TAG_PADDING = 6
    private const val TAG_EC_CURVE = 10
    private const val TAG_RSA_PUBLIC_EXPONENT = 200
    private const val TAG_ROLLBACK_RESISTANCE = 303
    private const val TAG_NO_AUTH_REQUIRED = 503
    private const val TAG_CREATION_DATETIME = 701
    private const val TAG_ORIGIN = 702
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_VERSION = 705
    private const val TAG_OS_PATCH_LEVEL = 706
    private const val TAG_ATTESTATION_APPLICATION_ID = 709
    private const val TAG_ID_BRAND = 710
    private const val TAG_ID_DEVICE = 711
    private const val TAG_ID_PRODUCT = 712
    private const val TAG_ID_SERIAL = 713
    private const val TAG_ID_IMEI = 714
    private const val TAG_ID_MEID = 715
    private const val TAG_ID_MANUFACTURER = 716
    private const val TAG_ID_MODEL = 717
    private const val TAG_VENDOR_PATCH_LEVEL = 718
    private const val TAG_BOOT_PATCH_LEVEL = 719
    private const val TAG_DEVICE_UNIQUE_ATTESTATION = 720

    fun hasAttestationExtension(cert: X509Certificate): Boolean = cert.getExtensionValue(KEY_DESCRIPTION_OID) != null

    fun parse(cert: X509Certificate): KeyDescription {
        val extension = cert.getExtensionValue(KEY_DESCRIPTION_OID)
            ?: throw AttestationParseException("Certificate has no key attestation extension ($KEY_DESCRIPTION_OID)")
        // getExtensionValue returns the DER OCTET STRING wrapping the extension value.
        val inner = try {
            ASN1OctetString.getInstance(extension).octets
        } catch (e: Exception) {
            throw AttestationParseException("Attestation extension is not an OCTET STRING", e)
        }
        return parse(inner)
    }

    fun parse(keyDescriptionDer: ByteArray): KeyDescription {
        try {
            val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(keyDescriptionDer))
            if (seq.size() < 8) throw AttestationParseException("KeyDescription has ${seq.size()} fields, expected 8")
            return KeyDescription(
                attestationVersion = intOf(seq.getObjectAt(0)),
                attestationSecurityLevel = SecurityLevel.from(enumOrIntOf(seq.getObjectAt(1))),
                keymasterVersion = intOf(seq.getObjectAt(2)),
                keymasterSecurityLevel = SecurityLevel.from(enumOrIntOf(seq.getObjectAt(3))),
                attestationChallenge = octetsOf(seq.getObjectAt(4)),
                uniqueId = octetsOf(seq.getObjectAt(5)),
                softwareEnforced = parseAuthorizationList(seq.getObjectAt(6), "softwareEnforced"),
                hardwareEnforced = parseAuthorizationList(seq.getObjectAt(7), "hardwareEnforced"),
            )
        } catch (e: AttestationParseException) {
            throw e
        } catch (e: Exception) {
            throw AttestationParseException("Malformed KeyDescription: ${e.message}", e)
        }
    }

    private fun parseAuthorizationList(obj: ASN1Encodable, name: String): AuthorizationList {
        val seq = ASN1Sequence.getInstance(obj)
        var purposes = emptySet<Int>()
        var algorithm: Int? = null
        var keySize: Int? = null
        var digests = emptySet<Int>()
        var paddings = emptySet<Int>()
        var ecCurve: Int? = null
        var rsaPublicExponent: Long? = null
        var rollbackResistance = false
        var noAuthRequired = false
        var creationDateTime: Long? = null
        var origin: Int? = null
        var rootOfTrust: RootOfTrust? = null
        var osVersion: Int? = null
        var osPatchLevel: Int? = null
        var appId: AttestationApplicationId? = null
        val ids = HashMap<Int, String>()
        var vendorPatchLevel: Int? = null
        var bootPatchLevel: Int? = null
        var deviceUnique = false
        val unknown = ArrayList<Int>()

        for (element in seq) {
            val tagged = ASN1TaggedObject.getInstance(element)
            val tag = tagged.tagNo
            val value = tagged.explicitBaseObject
            try {
                when (tag) {
                    TAG_PURPOSE -> purposes = intSetOf(value)
                    TAG_ALGORITHM -> algorithm = intOf(value)
                    TAG_KEY_SIZE -> keySize = intOf(value)
                    TAG_DIGEST -> digests = intSetOf(value)
                    TAG_PADDING -> paddings = intSetOf(value)
                    TAG_EC_CURVE -> ecCurve = intOf(value)
                    TAG_RSA_PUBLIC_EXPONENT -> rsaPublicExponent = longOf(value)
                    TAG_ROLLBACK_RESISTANCE -> rollbackResistance = true
                    TAG_NO_AUTH_REQUIRED -> noAuthRequired = true
                    TAG_CREATION_DATETIME -> creationDateTime = longOf(value)
                    TAG_ORIGIN -> origin = intOf(value)
                    TAG_ROOT_OF_TRUST -> rootOfTrust = parseRootOfTrust(value)
                    TAG_OS_VERSION -> osVersion = intOf(value)
                    TAG_OS_PATCH_LEVEL -> osPatchLevel = intOf(value)
                    TAG_ATTESTATION_APPLICATION_ID -> appId = parseApplicationId(octetsOf(value))
                    in TAG_ID_BRAND..TAG_ID_MODEL -> ids[tag] = String(octetsOf(value), Charsets.UTF_8)
                    TAG_VENDOR_PATCH_LEVEL -> vendorPatchLevel = intOf(value)
                    TAG_BOOT_PATCH_LEVEL -> bootPatchLevel = intOf(value)
                    TAG_DEVICE_UNIQUE_ATTESTATION -> deviceUnique = true
                    else -> unknown += tag
                }
            } catch (e: Exception) {
                throw AttestationParseException("Malformed $name tag [$tag]: ${e.message}", e)
            }
        }

        return AuthorizationList(
            purposes = purposes, algorithm = algorithm, keySize = keySize, digests = digests, paddings = paddings,
            ecCurve = ecCurve, rsaPublicExponent = rsaPublicExponent, rollbackResistance = rollbackResistance,
            noAuthRequired = noAuthRequired, creationDateTime = creationDateTime, origin = origin,
            rootOfTrust = rootOfTrust, osVersion = osVersion, osPatchLevel = osPatchLevel,
            attestationApplicationId = appId,
            idBrand = ids[TAG_ID_BRAND], idDevice = ids[TAG_ID_DEVICE], idProduct = ids[TAG_ID_PRODUCT],
            idSerial = ids[TAG_ID_SERIAL], idImei = ids[TAG_ID_IMEI], idMeid = ids[TAG_ID_MEID],
            idManufacturer = ids[TAG_ID_MANUFACTURER], idModel = ids[TAG_ID_MODEL],
            vendorPatchLevel = vendorPatchLevel, bootPatchLevel = bootPatchLevel,
            deviceUniqueAttestation = deviceUnique, unknownTags = unknown,
        )
    }

    private fun parseRootOfTrust(obj: ASN1Encodable): RootOfTrust {
        val seq = ASN1Sequence.getInstance(obj)
        if (seq.size() < 3) throw AttestationParseException("RootOfTrust has ${seq.size()} fields, expected >= 3")
        return RootOfTrust(
            verifiedBootKey = octetsOf(seq.getObjectAt(0)),
            deviceLocked = ASN1Boolean.getInstance(seq.getObjectAt(1)).isTrue,
            verifiedBootState = VerifiedBootState.from(enumOrIntOf(seq.getObjectAt(2))),
            verifiedBootHash = if (seq.size() > 3) octetsOf(seq.getObjectAt(3)) else null,
        )
    }

    private fun parseApplicationId(der: ByteArray): AttestationApplicationId {
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der))
        if (seq.size() < 2) throw AttestationParseException("AttestationApplicationId has ${seq.size()} fields")
        val packages = ASN1Set.getInstance(seq.getObjectAt(0)).map { info ->
            val infoSeq = ASN1Sequence.getInstance(info)
            AttestationPackageInfo(
                packageName = String(octetsOf(infoSeq.getObjectAt(0)), Charsets.UTF_8),
                version = longOf(infoSeq.getObjectAt(1)),
            )
        }
        val digests = ASN1Set.getInstance(seq.getObjectAt(1)).map { octetsOf(it) }
        return AttestationApplicationId(packages, digests)
    }

    private fun octetsOf(obj: ASN1Encodable): ByteArray = ASN1OctetString.getInstance(obj).octets

    private fun intSetOf(obj: ASN1Encodable): Set<Int> = ASN1Set.getInstance(obj).map { intOf(it) }.toSet()

    private fun intOf(obj: ASN1Encodable): Int = ASN1Integer.getInstance(obj).value.toIntChecked()

    private fun longOf(obj: ASN1Encodable): Long {
        val v = ASN1Integer.getInstance(obj).value
        if (v.bitLength() > 63) throw AttestationParseException("INTEGER does not fit in a long")
        return v.toLong()
    }

    /** Older Keymaster implementations encode some ENUMERATED fields as INTEGER; accept both. */
    private fun enumOrIntOf(obj: ASN1Encodable): Int = when (val primitive = obj.toASN1Primitive()) {
        is ASN1Enumerated -> primitive.value.toIntChecked()
        is ASN1Integer -> primitive.value.toIntChecked()
        else -> throw AttestationParseException("Expected ENUMERATED, got ${primitive.javaClass.simpleName}")
    }

    // BigInteger.intValueExact() is not available on older Android API levels.
    private fun BigInteger.toIntChecked(): Int {
        if (bitLength() > 31) throw AttestationParseException("INTEGER does not fit in an int")
        return toInt()
    }
}
