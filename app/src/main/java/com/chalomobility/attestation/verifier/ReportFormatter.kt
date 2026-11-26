package com.chalomobility.attestation.verifier

import java.security.cert.X509Certificate

/**
 * Human-readable output for attestation data, used by the mock backend to show what it received.
 *
 * Device-unique identifiers (serial, IMEI, MEID) are masked.
 */
object ReportFormatter {

    fun describeChain(chain: List<X509Certificate>): List<String> = buildList {
        add("Certificate chain (${chain.size}):")
        chain.forEachIndexed { i, cert ->
            val role = when (i) {
                0 -> "leaf"
                chain.lastIndex -> "root"
                else -> "intermediate"
            }
            add("  [$i] $role")
            add("      subject : ${cert.subjectX500Principal.name}")
            add("      issuer  : ${cert.issuerX500Principal.name}")
            add("      serial  : ${cert.serialNumber.toString(16)}")
            add("      validity: ${cert.notBefore} → ${cert.notAfter}")
            add("      key     : ${cert.publicKey.algorithm}, sig ${cert.sigAlgName}")
            add("      sha256  : ${Codec.sha256Hex(cert.encoded)}")
        }
    }

    fun describe(desc: KeyDescription): List<String> = buildList {
        add("Attestation version : ${desc.attestationVersion} (${KmConstants.attestationVersionName(desc.attestationVersion)})")
        add("Attestation level   : ${desc.attestationSecurityLevel}")
        add("Keymaster version   : ${desc.keymasterVersion}")
        add("Keymaster level     : ${desc.keymasterSecurityLevel}")
        add("Challenge           : ${Codec.mask(Codec.hex(desc.attestationChallenge), 8)} (${desc.attestationChallenge.size} bytes)")
        if (desc.uniqueId.isNotEmpty()) add("Unique ID           : present (${desc.uniqueId.size} bytes)")
        if (desc.attestationSecurityLevel == SecurityLevel.SOFTWARE) {
            // Software attestation: one list holds both the key properties and the OS-supplied fields.
            add("Enforced by SOFTWARE:")
            describeList(desc.softwareEnforced, desc, setOf(Expect.SECURE_HARDWARE, Expect.ANDROID_OS)).forEach { add("  $it") }
        } else {
            add("Enforced by HARDWARE:")
            describeList(desc.hardwareEnforced, desc, setOf(Expect.SECURE_HARDWARE)).forEach { add("  $it") }
            val sw = describeList(desc.softwareEnforced, desc, setOf(Expect.ANDROID_OS))
            if (sw.isNotEmpty()) {
                add("Enforced by SOFTWARE (Android OS):")
                sw.forEach { add("  $it") }
            }
        }
    }

    /** Which expected fields a list should carry, so missing ones are shown with a reason instead of dropped. */
    private enum class Expect {
        /** Root of trust, OS version and patch levels: reported by the TEE/StrongBox. */
        SECURE_HARDWARE,

        /** Attestation application ID: added by the Android Keystore. */
        ANDROID_OS,
    }

    private fun unavailable(reason: String) = "unavailable – $reason"

    private fun describeList(list: AuthorizationList, desc: KeyDescription, expect: Set<Expect>): List<String> = buildList {
        val hw = Expect.SECURE_HARDWARE in expect
        // A field only counts as missing if neither list carries it (some devices put OS fields in the software list).
        fun missing(selector: (AuthorizationList) -> Any?) = desc.anyList(selector) == null
        if (list.algorithm != null) {
            add(
                "Key: ${KmConstants.algorithmName(list.algorithm)} ${list.keySize ?: ""}" +
                    (list.ecCurve?.let { " curve ${KmConstants.curveName(it)}" } ?: ""),
            )
        }
        if (list.purposes.isNotEmpty()) add("Purposes: ${list.purposes.joinToString { KmConstants.purposeName(it) }}")
        if (list.digests.isNotEmpty()) add("Digests: ${list.digests.joinToString { KmConstants.digestName(it) }}")
        if (list.paddings.isNotEmpty()) add("Paddings: ${list.paddings.joinToString { KmConstants.paddingName(it) }}")
        list.origin?.let { add("Origin: ${KmConstants.originName(it)}") }
        if (list.noAuthRequired) add("No user auth required")
        if (list.rollbackResistance) add("Rollback resistant")
        list.creationDateTime?.let { add("Created: ${java.util.Date(it)}") }
        val rot = list.rootOfTrust
        if (rot != null) {
            add("Root of trust:")
            add("  verifiedBootState: ${rot.verifiedBootState}")
            add("  deviceLocked     : ${rot.deviceLocked}")
            add("  verifiedBootKey  : ${Codec.mask(Codec.hex(rot.verifiedBootKey), 8)}")
            add(
                "  verifiedBootHash : " +
                    (rot.verifiedBootHash?.let { Codec.mask(Codec.hex(it), 8) } ?: unavailable(FieldAvailability.verifiedBootHash(desc))),
            )
        } else if (hw && missing { it.rootOfTrust }) {
            add("Root of trust: ${unavailable(FieldAvailability.rootOfTrust(desc))}")
        }
        fun field(label: String, value: Any?, selector: (AuthorizationList) -> Any?, reason: () -> String) {
            when {
                value != null -> add("$label: $value")
                hw && missing(selector) -> add("$label: ${unavailable(reason())}")
            }
        }
        field("OS version", list.osVersion, { it.osVersion }) { FieldAvailability.osField(desc) }
        field("OS patch level", list.osPatchLevel, { it.osPatchLevel }) { FieldAvailability.osField(desc) }
        field("Vendor patch level", list.vendorPatchLevel, { it.vendorPatchLevel }) { FieldAvailability.vendorOrBootPatch(desc) }
        field("Boot patch level", list.bootPatchLevel, { it.bootPatchLevel }) { FieldAvailability.vendorOrBootPatch(desc) }
        val app = list.attestationApplicationId
        when {
            app != null -> {
                add("App: ${app.packageInfos.joinToString { "${it.packageName} v${it.version}" }.ifEmpty { "(no package listed)" }}")
                if (app.signatureDigests.isEmpty()) add("  signer SHA-256: ${unavailable("no signing-certificate digest in the record")}")
                app.signatureDigests.forEach { add("  signer SHA-256: ${Codec.hex(it)}") }
            }
            Expect.ANDROID_OS in expect && missing { it.attestationApplicationId } -> {
                add("App: ${unavailable(FieldAvailability.appId(desc))}")
                add("  signer SHA-256: unavailable – not in the record (it is part of the App field)")
            }
        }
        val ids = listOfNotNull(
            list.idBrand?.let { "brand=$it" },
            list.idManufacturer?.let { "manufacturer=$it" },
            list.idModel?.let { "model=$it" },
            list.idDevice?.let { "device=$it" },
            list.idProduct?.let { "product=$it" },
            list.idSerial?.let { "serial=${Codec.mask(it, 2)}" },
            list.idImei?.let { "imei=${Codec.mask(it, 2)}" },
            list.idMeid?.let { "meid=${Codec.mask(it, 2)}" },
        )
        if (ids.isNotEmpty()) add("Attested device IDs: ${ids.joinToString()}")
        if (list.deviceUniqueAttestation) add("Device-unique attestation")
        if (list.unknownTags.isNotEmpty()) add("Uninterpreted tags: ${list.unknownTags}")
    }
}
