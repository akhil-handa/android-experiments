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
        add("Enforced by ${if (desc.attestationSecurityLevel == SecurityLevel.SOFTWARE) "SOFTWARE" else "HARDWARE"}:")
        describeList(desc.enforced).forEach { add("  $it") }
        if (desc.attestationSecurityLevel != SecurityLevel.SOFTWARE) {
            val sw = describeList(desc.softwareEnforced)
            if (sw.isNotEmpty()) {
                add("Enforced by SOFTWARE (Android OS):")
                sw.forEach { add("  $it") }
            }
        }
    }

    private fun describeList(list: AuthorizationList): List<String> = buildList {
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
        list.rootOfTrust?.let { rot ->
            add("Root of trust:")
            add("  verifiedBootState: ${rot.verifiedBootState}")
            add("  deviceLocked     : ${rot.deviceLocked}")
            add("  verifiedBootKey  : ${Codec.mask(Codec.hex(rot.verifiedBootKey), 8)}")
            rot.verifiedBootHash?.let { add("  verifiedBootHash : ${Codec.mask(Codec.hex(it), 8)}") }
        }
        list.osVersion?.let { add("OS version: $it") }
        list.osPatchLevel?.let { add("OS patch level: $it") }
        list.vendorPatchLevel?.let { add("Vendor patch level: $it") }
        list.bootPatchLevel?.let { add("Boot patch level: $it") }
        list.attestationApplicationId?.let { app ->
            add("App: ${app.packageInfos.joinToString { "${it.packageName} v${it.version}" }}")
            app.signatureDigests.forEach { add("  signer SHA-256: ${Codec.hex(it)}") }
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
