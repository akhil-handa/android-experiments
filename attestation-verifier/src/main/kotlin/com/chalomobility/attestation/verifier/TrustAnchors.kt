package com.chalomobility.attestation.verifier

import java.io.InputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

enum class RootType {
    /** Google Hardware Attestation Root: device keys provisioned by Google (GMS-certified / RKP). */
    GOOGLE,

    /** A root an OEM (Sunmi / PAX / Ingenico / SoC vendor) supplied and we chose to trust. */
    OEM,

    /** AOSP software keystore root. Proves nothing about the hardware. */
    SOFTWARE,

    /** Not in our trust store. */
    UNKNOWN,
}

class TrustAnchor(val name: String, val type: RootType, val certificate: X509Certificate)

class RootMatch(val type: RootType, val name: String)

/**
 * The set of attestation roots this verifier trusts.
 *
 * Roots are matched by **public key**, not by certificate bytes: Google re-issued the RSA root several
 * times with the same key, so a device chain may end in any of those copies.
 *
 * Default anchors are listed in `trust/anchors.txt` on the classpath. To trust a POS vendor's root, put its
 * PEM under `trust/oem/` and add an `OEM|<name>|<path>` line there, after checking the fingerprint
 * with the vendor through a trusted channel.
 */
class TrustAnchors(val anchors: List<TrustAnchor>) {

    fun classify(root: X509Certificate): RootMatch {
        val key = root.publicKey.encoded
        anchors.firstOrNull { it.certificate.publicKey.encoded.contentEquals(key) }?.let {
            return RootMatch(it.type, it.name)
        }
        // Detected by name only for reporting. A software root is never trusted, so a spoofed name gains nothing.
        val subject = root.subjectX500Principal.name
        if (subject.contains("Software Attestation", ignoreCase = true)) {
            return RootMatch(RootType.SOFTWARE, "Android Keystore Software Attestation Root")
        }
        return RootMatch(RootType.UNKNOWN, subject)
    }

    fun plus(anchor: TrustAnchor) = TrustAnchors(anchors + anchor)

    companion object {
        private const val INDEX = "trust/anchors.txt"

        fun loadDefault(classLoader: ClassLoader = TrustAnchors::class.java.classLoader!!): TrustAnchors {
            val index = classLoader.getResourceAsStream(INDEX)
                ?: throw IllegalStateException("Missing $INDEX on classpath")
            val anchors = index.bufferedReader().useLines { lines ->
                lines.map { it.trim() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .map { line ->
                        val parts = line.split("|")
                        require(parts.size == 3) { "Bad trust anchor line: $line" }
                        val type = RootType.valueOf(parts[0].trim())
                        require(type == RootType.GOOGLE || type == RootType.OEM) { "Only GOOGLE/OEM anchors allowed: $line" }
                        val stream = classLoader.getResourceAsStream(parts[2].trim())
                            ?: throw IllegalStateException("Missing trust anchor resource ${parts[2]}")
                        TrustAnchor(parts[1].trim(), type, readCertificate(stream))
                    }
                    .toList()
            }
            return TrustAnchors(anchors)
        }

        fun readCertificate(stream: InputStream): X509Certificate = stream.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }
}
