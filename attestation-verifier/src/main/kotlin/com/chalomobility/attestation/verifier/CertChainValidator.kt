package com.chalomobility.attestation.verifier

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

class ChainValidationResult(
    val certificates: List<X509Certificate>,
    val rootType: RootType,
    val rootName: String,
    val errors: List<String>,
    val warnings: List<String>,
) {
    val signaturesValid: Boolean get() = errors.isEmpty()
    val leaf: X509Certificate? get() = certificates.firstOrNull()
}

/**
 * Structural validation of a leaf-first attestation chain:
 * - each certificate is signed by the next one, and the last is self-signed
 * - issuer/subject names link up
 * - every non-leaf certificate is a CA and currently valid
 * - the attestation extension appears in the leaf only
 * - the root is classified against [TrustAnchors] (whether that root type is acceptable is the policy's call)
 *
 * PKIX CertPathValidator isn't used: attestation leaf certificates routinely carry odd validity periods
 * (e.g. notBefore = key creation time on a device with a wrong clock, or notAfter in the past), which
 * Google's own guidance treats as non-fatal. Leaf date problems are therefore warnings.
 */
class CertChainValidator(
    private val anchors: TrustAnchors,
    private val time: TimeSource = TimeSource.SYSTEM,
) {

    fun validate(chainDer: List<ByteArray>): ChainValidationResult {
        val errors = ArrayList<String>()
        val warnings = ArrayList<String>()

        val certs = try {
            val factory = CertificateFactory.getInstance("X.509")
            chainDer.map { factory.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }
        } catch (e: Exception) {
            return ChainValidationResult(emptyList(), RootType.UNKNOWN, "-", listOf("Unparseable certificate: ${e.message}"), warnings)
        }

        if (certs.size < 2) {
            errors += "Chain has ${certs.size} certificate(s): the device returned no attestation chain " +
                "(keystore attestation unsupported, or a self-signed placeholder)"
        }

        val now = Date(time.nowMillis())
        for (i in certs.indices) {
            val cert = certs[i]
            val issuer = if (i + 1 < certs.size) certs[i + 1] else cert
            val label = if (i == 0) "leaf" else if (i == certs.lastIndex) "root" else "intermediate[$i]"

            try {
                cert.verify(issuer.publicKey)
            } catch (e: Exception) {
                errors += "$label signature does not verify against ${if (issuer === cert) "itself" else "next certificate"}: ${e.javaClass.simpleName}"
            }
            if (cert.issuerX500Principal != issuer.subjectX500Principal) {
                errors += "$label issuer name does not match the next certificate's subject"
            }
            try {
                cert.checkValidity(now)
            } catch (e: Exception) {
                val msg = "$label is outside its validity period (${cert.notBefore} – ${cert.notAfter})"
                if (i == 0) warnings += msg else errors += msg
            }
            if (i > 0 && cert.basicConstraints < 0) {
                errors += "$label is not a CA certificate (basicConstraints missing)"
            }
            if (i > 0 && KeyDescriptionParser.hasAttestationExtension(cert)) {
                errors += "$label unexpectedly carries an attestation extension (only the leaf may)"
            }
        }

        val root = certs.lastOrNull()
        val match = if (root != null) anchors.classify(root) else RootMatch(RootType.UNKNOWN, "-")
        return ChainValidationResult(certs, match.type, match.name, errors, warnings)
    }
}
