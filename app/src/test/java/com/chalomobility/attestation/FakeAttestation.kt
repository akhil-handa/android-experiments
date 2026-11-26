package com.chalomobility.attestation

import com.chalomobility.attestation.verifier.RootType
import com.chalomobility.attestation.verifier.TrustAnchor
import com.chalomobility.attestation.verifier.TrustAnchors
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.atomic.AtomicLong

/** Builds synthetic attestation chains (test OEM root → intermediate → leaf with a crafted extension). */
class FakeAttestation(rootName: String = "Test OEM Attestation Root") {

    companion object {
        const val PACKAGE = "com.chalomobility.experiments"
        val SIGNER_CERT_BYTES = "fake-signing-certificate".toByteArray()
        val SIGNER_DIGEST: ByteArray = MessageDigest.getInstance("SHA-256").digest(SIGNER_CERT_BYTES)
        val BOOT_KEY = ByteArray(32) { it.toByte() }
        private val serials = AtomicLong(1000)

        fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1")); generateKeyPair()
        }

        fun rsaKeyPair(): KeyPair = KeyPairGenerator.getInstance("RSA").run { initialize(2048); generateKeyPair() }
    }

    private val day = 24 * 60 * 60 * 1000L
    val rootKey = ecKeyPair()
    val rootCert = caCert(rootName, rootName, rootKey.public, rootKey.private)
    val intermediateKey = ecKeyPair()
    val intermediateCert = caCert("Test Intermediate", rootName, intermediateKey.public, rootKey.private)

    val anchors = TrustAnchors(listOf(TrustAnchor(rootName, RootType.OEM, rootCert)))

    class Params(
        val challenge: ByteArray,
        val securityLevel: Int = 1, // TEE
        val algorithm: Int = 3, // EC
        val keySize: Int = 256,
        val purposes: Set<Int> = setOf(2), // SIGN
        val origin: Int = 0, // GENERATED
        val bootState: Int = 0, // VERIFIED
        val deviceLocked: Boolean = true,
        val osPatchLevel: Int = 202605,
        val packageName: String = PACKAGE,
        val signerDigest: ByteArray = SIGNER_DIGEST,
        /** false mimics devices whose Keystore leaves out the attestation application ID. */
        val includeAppId: Boolean = true,
        val attestationVersion: Int = 200,
        val brand: String? = null,
        val model: String? = null,
    )

    /** Leaf-first DER chain for [leafKey] carrying an attestation extension built from [params]. */
    fun chain(leafKey: PublicKey, params: Params, signer: PrivateKey = intermediateKey.private): List<ByteArray> {
        val leaf = leafCert(leafKey, keyDescription(params), signer)
        return listOf(leaf.encoded, intermediateCert.encoded, rootCert.encoded)
    }

    fun keyDescription(p: Params): ByteArray {
        val keyProps = ArrayList<ASN1Encodable>().apply {
            add(tagged(1, DERSet(ASN1EncodableVector().apply { p.purposes.forEach { add(ASN1Integer(it.toLong())) } })))
            add(tagged(2, ASN1Integer(p.algorithm.toLong())))
            add(tagged(3, ASN1Integer(p.keySize.toLong())))
            if (p.algorithm == 3) add(tagged(10, ASN1Integer(1)))
            add(tagged(702, ASN1Integer(p.origin.toLong())))
            add(
                tagged(
                    704,
                    DERSequence(
                        arrayOf(
                            DEROctetString(BOOT_KEY), ASN1Boolean.getInstance(p.deviceLocked),
                            ASN1Enumerated(p.bootState), DEROctetString(ByteArray(32) { 7 }),
                        ),
                    ),
                ),
            )
            add(tagged(705, ASN1Integer(140000)))
            add(tagged(706, ASN1Integer(p.osPatchLevel.toLong())))
            p.brand?.let { add(tagged(710, DEROctetString(it.toByteArray()))) }
            p.model?.let { add(tagged(717, DEROctetString(it.toByteArray()))) }
        }
        val appId = DERSequence(
            arrayOf(
                DERSet(DERSequence(arrayOf(DEROctetString(p.packageName.toByteArray()), ASN1Integer(1)))),
                DERSet(DEROctetString(p.signerDigest)),
            ),
        )
        val software = ArrayList<ASN1Encodable>().apply {
            if (p.includeAppId) add(tagged(709, DEROctetString(appId.encoded)))
            if (p.securityLevel == 0) addAll(keyProps)
        }
        val hardware = if (p.securityLevel == 0) emptyList() else keyProps
        return DERSequence(
            arrayOf(
                ASN1Integer(p.attestationVersion.toLong()), ASN1Enumerated(p.securityLevel),
                ASN1Integer(p.attestationVersion.toLong()), ASN1Enumerated(p.securityLevel),
                DEROctetString(p.challenge), DEROctetString(ByteArray(0)),
                DERSequence(software.sortedBy { (it as DERTaggedObject).tagNo }.toTypedArray()),
                DERSequence(hardware.sortedBy { (it as DERTaggedObject).tagNo }.toTypedArray()),
            ),
        ).encoded
    }

    private fun tagged(tag: Int, value: ASN1Encodable) = DERTaggedObject(true, tag, value)

    private fun caCert(subject: String, issuer: String, key: PublicKey, signer: PrivateKey): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=$issuer"), BigInteger.valueOf(serials.incrementAndGet()),
            Date(System.currentTimeMillis() - day), Date(System.currentTimeMillis() + 3650 * day),
            X500Name("CN=$subject"), key,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        return sign(builder, signer)
    }

    private fun leafCert(key: PublicKey, extension: ByteArray, signer: PrivateKey): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=Test Intermediate"), BigInteger.ONE,
            Date(System.currentTimeMillis() - day), Date(System.currentTimeMillis() + 365 * day),
            X500Name("CN=Android Keystore Key"), key,
        )
        builder.addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"), false, ASN1Primitive.fromByteArray(extension))
        return sign(builder, signer)
    }

    private fun sign(builder: JcaX509v3CertificateBuilder, signer: PrivateKey): X509Certificate =
        JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signer)))
}
