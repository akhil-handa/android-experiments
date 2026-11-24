package com.chalomobility.experiments.attestation

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.chalomobility.attestation.model.DeviceInfo
import com.chalomobility.attestation.verifier.Codec

enum class PosVendor { SUNMI, PAX, INGENICO, OTHER }

data class DeviceCapabilities(
    val deviceInfo: DeviceInfo,
    val vendor: PosVendor,
    /** Android Key Attestation API (setAttestationChallenge) exists from API 24. */
    val keyAttestationApi: Boolean,
    /** FEATURE_HARDWARE_KEYSTORE version (API 31+ only; e.g. 41 = Keymaster 4.1, 100+ = KeyMint). */
    val hardwareKeystoreVersion: Int?,
    val strongBox: Boolean,
    val appAttestKey: Boolean,
    val deviceIdAttestation: Boolean,
    /** WrappedKeyEntry / PURPOSE_WRAP_KEY exist from API 28. */
    val secureImportApi: Boolean,
    /** Result of an actual on-device secure-import probe (null = not probed). */
    val secureImportWorks: Boolean?,
    /** SHA-256 of this app's signing certificate(s), lowercase hex. */
    val signerDigestsHex: Set<String>,
)

/**
 * Reads what the device can do for attestation and prints it. Pure capability reporting:
 * nothing here is trusted by the backend, which relies only on the attested certificate chain.
 */
class DeviceCapabilityChecker(private val context: Context, private val log: AttestationLog) {

    fun check(): DeviceCapabilities {
        val pm = context.packageManager
        val sdk = Build.VERSION.SDK_INT
        val info = DeviceInfo(
            manufacturer = Build.MANUFACTURER.orEmpty(),
            brand = Build.BRAND.orEmpty(),
            model = Build.MODEL.orEmpty(),
            device = Build.DEVICE.orEmpty(),
            product = Build.PRODUCT.orEmpty(),
            sdkInt = sdk,
            osRelease = Build.VERSION.RELEASE.orEmpty(),
            securityPatch = if (sdk >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH.orEmpty() else "",
            gmsAvailable = isInstalled(pm, GMS_PACKAGE),
            appPackage = context.packageName,
        )
        val vendor = detectVendor(info)

        val hwKeystoreVersion = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            pm.systemAvailableFeatures.firstOrNull { it.name == PackageManager.FEATURE_HARDWARE_KEYSTORE }?.version
        } else null
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val appAttestKey = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && pm.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY)
        val idAttestation = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm.hasSystemFeature(FEATURE_DEVICE_ID_ATTESTATION)

        val caps = DeviceCapabilities(
            deviceInfo = info,
            vendor = vendor,
            keyAttestationApi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N,
            hardwareKeystoreVersion = hwKeystoreVersion,
            strongBox = strongBox,
            appAttestKey = appAttestKey,
            deviceIdAttestation = idAttestation,
            secureImportApi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P,
            secureImportWorks = null,
            signerDigestsHex = signerDigests(pm),
        )
        print(caps)
        return caps
    }

    private fun print(c: DeviceCapabilities) {
        val d = c.deviceInfo
        log.info("Device        : ${d.manufacturer} ${d.model} (brand=${d.brand}, device=${d.device}, product=${d.product})")
        log.info("POS vendor    : ${c.vendor}" + if (c.vendor == PosVendor.OTHER) " (not a known Sunmi/PAX/Ingenico build)" else "")
        log.info("Android       : ${d.osRelease} (API ${d.sdkInt}), security patch ${d.securityPatch.ifEmpty { "unknown" }}")
        if (d.gmsAvailable) {
            log.info("Play Services : installed (not used – this flow works without GMS)")
        } else {
            log.warn("Play Services : NOT installed → Play Integrity unavailable; using Android Key Attestation")
        }
        if (c.keyAttestationApi) log.ok("Key attestation API available (API ≥ 24)") else log.error("Key attestation API unavailable (API < 24)")
        log.info(
            "Hardware keystore feature: " + when {
                c.hardwareKeystoreVersion != null -> "version ${c.hardwareKeystoreVersion}"
                d.sdkInt >= Build.VERSION_CODES.S -> "not declared"
                else -> "not reportable below Android 12 (determined from the attestation itself)"
            },
        )
        log.info("StrongBox     : ${yesNo(c.strongBox, d.sdkInt >= Build.VERSION_CODES.P)}")
        log.info("App attest key: ${yesNo(c.appAttestKey, d.sdkInt >= Build.VERSION_CODES.S)}")
        log.info("Device ID attestation: ${yesNo(c.deviceIdAttestation, d.sdkInt >= Build.VERSION_CODES.Q)}")
        log.info("Secure key import API: ${if (c.secureImportApi) "available (API ≥ 28) – probing next" else "unavailable (API < 28) → RSA-OAEP fallback"}")
        log.info("App signer SHA-256: ${c.signerDigestsHex.joinToString { Codec.mask(it, 8) }}")
    }

    private fun yesNo(value: Boolean, apiSupportsQuery: Boolean) =
        if (!apiSupportsQuery) "n/a on this API level" else if (value) "yes" else "no"

    /**
     * Matches on the manufacturer/brand strings these vendors commonly report. Informational only:
     * the strings vary by model and firmware (e.g. some Ingenico APOS terminals may report the ODM name),
     * so check them on your actual devices.
     */
    private fun detectVendor(info: DeviceInfo): PosVendor {
        val s = "${info.manufacturer} ${info.brand}".lowercase()
        return when {
            "sunmi" in s -> PosVendor.SUNMI
            "pax" in s -> PosVendor.PAX
            "ingenico" in s || "landi" in s -> PosVendor.INGENICO
            else -> PosVendor.OTHER
        }
    }

    private fun isInstalled(pm: PackageManager, pkg: String): Boolean = try {
        packageInfo(pm, pkg, 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    @Suppress("DEPRECATION")
    private fun signerDigests(pm: PackageManager): Set<String> {
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            // Current signer(s) only, matching what Keystore puts into attestationApplicationId.
            packageInfo(pm, context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
        } else {
            packageInfo(pm, context.packageName, PackageManager.GET_SIGNATURES).signatures
        }
        return signatures.orEmpty().map { Codec.sha256Hex(it.toByteArray()) }.toSet()
    }

    @Suppress("DEPRECATION")
    private fun packageInfo(pm: PackageManager, pkg: String, flags: Int): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(pkg, flags)
        }

    companion object {
        private const val GMS_PACKAGE = "com.google.android.gms"

        // AOSP feature flag for ID attestation (Android 10+). It is a @SystemApi constant, not in the public SDK,
        // so the string is used directly. Informational only; key generation retries without device properties.
        private const val FEATURE_DEVICE_ID_ATTESTATION = "android.software.device_id_attestation"
    }
}
