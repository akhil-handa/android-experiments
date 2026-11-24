package com.chalomobility.attestation

import com.chalomobility.attestation.FakeAttestation.Params
import com.chalomobility.attestation.model.Verdict
import com.chalomobility.attestation.model.WrappingKeyPurpose
import com.chalomobility.attestation.verifier.AttestationPolicy
import com.chalomobility.attestation.verifier.AttestationVerifier
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.KeyDescriptionParser
import com.chalomobility.attestation.verifier.KeyRole
import com.chalomobility.attestation.verifier.KeyVerification
import com.chalomobility.attestation.verifier.RevocationChecker
import com.chalomobility.attestation.verifier.RootType
import com.chalomobility.attestation.verifier.SecurityLevel
import com.chalomobility.attestation.verifier.TrustAnchors
import com.chalomobility.attestation.verifier.VerificationReport
import com.chalomobility.attestation.verifier.VerifiedBootState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class AttestationVerifierTest {

    private val fake = FakeAttestation()
    private val challenge = ByteArray(32) { 42 }
    private val policy = AttestationPolicy.strict(FakeAttestation.PACKAGE, setOf(Codec.hex(FakeAttestation.SIGNER_DIGEST)))
    private val noRevocations = RevocationChecker(liveFetchEnabled = false, snapshotLoader = { """{"entries":{}}""" })

    private fun verifier(
        anchors: TrustAnchors = fake.anchors,
        revocation: RevocationChecker = noRevocations,
        p: AttestationPolicy = policy,
    ) = AttestationVerifier(p, anchors, revocation)

    private fun verifySigning(params: Params, v: AttestationVerifier = verifier(), expected: ByteArray? = challenge): KeyVerification =
        v.verifyKey(KeyRole.SIGNING, fake.chain(FakeAttestation.ecKeyPair().public, params), expected)

    private fun KeyVerification.failed(name: String) = checks.any { it.name == name && it.required && !it.passed }
    private fun KeyVerification.verdict() = VerificationReport("t", listOf(this), emptyList()).verdict

    @Test
    fun parserReadsAllFields() {
        val der = fake.chain(FakeAttestation.ecKeyPair().public, Params(challenge, brand = "SUNMI", model = "P2"))
        val leaf = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der[0])) as X509Certificate
        val desc = KeyDescriptionParser.parse(leaf)
        assertEquals(200, desc.attestationVersion)
        assertEquals(SecurityLevel.TRUSTED_ENVIRONMENT, desc.attestationSecurityLevel)
        assertTrue(desc.attestationChallenge.contentEquals(challenge))
        assertEquals(setOf(2), desc.hardwareEnforced.purposes)
        assertEquals(3, desc.hardwareEnforced.algorithm)
        assertEquals(VerifiedBootState.VERIFIED, desc.hardwareEnforced.rootOfTrust!!.verifiedBootState)
        assertTrue(desc.hardwareEnforced.rootOfTrust!!.deviceLocked)
        assertEquals(202605, desc.hardwareEnforced.osPatchLevel)
        assertEquals("SUNMI", desc.hardwareEnforced.idBrand)
        assertEquals("P2", desc.hardwareEnforced.idModel)
        val app = desc.softwareEnforced.attestationApplicationId!!
        assertEquals(FakeAttestation.PACKAGE, app.packageInfos.single().packageName)
        assertTrue(app.signatureDigests.single().contentEquals(FakeAttestation.SIGNER_DIGEST))
    }

    @Test
    fun hardwareBackedKeyFromTrustedRootIsTrusted() {
        val result = verifySigning(Params(challenge))
        assertEquals(result.checks.joinToString("\n") { "${it.label} ${it.name}: ${it.detail}" }, Verdict.TRUSTED, result.verdict())
        assertEquals(RootType.OEM, result.chain.rootType)
    }

    @Test
    fun wrongChallengeIsRejected() = assertTrue(verifySigning(Params(ByteArray(32) { 1 })).failed("Challenge"))

    @Test
    fun missingChallengeIsRejected() = assertTrue(verifySigning(Params(challenge), expected = null).failed("Challenge"))

    @Test
    fun softwareAttestationIsRejected() {
        val r = verifySigning(Params(challenge, securityLevel = 0))
        assertTrue(r.failed("Attestation security level"))
        assertEquals(Verdict.REJECTED, r.verdict())
    }

    @Test
    fun unverifiedBootIsRejected() = assertTrue(verifySigning(Params(challenge, bootState = 2)).failed("Verified boot"))

    @Test
    fun unlockedBootloaderIsRejected() = assertTrue(verifySigning(Params(challenge, deviceLocked = false)).failed("Bootloader locked"))

    @Test
    fun importedKeyIsRejected() = assertTrue(verifySigning(Params(challenge, origin = 2)).failed("Key origin"))

    @Test
    fun wrongPackageIsRejected() = assertTrue(verifySigning(Params(challenge, packageName = "com.evil.app")).failed("App identity"))

    @Test
    fun wrongSignerIsRejected() = assertTrue(verifySigning(Params(challenge, signerDigest = ByteArray(32))).failed("App identity"))

    @Test
    fun oldPatchLevelIsRejectedWhenMinimumConfigured() {
        val strictPatch = policy.copy(minOsPatchLevel = 202701)
        assertTrue(verifySigning(Params(challenge), verifier(p = strictPatch)).failed("OS patch level"))
    }

    @Test
    fun unknownRootIsRejected() {
        val r = verifySigning(Params(challenge), verifier(anchors = TrustAnchors(emptyList())))
        assertEquals(RootType.UNKNOWN, r.chain.rootType)
        assertTrue(r.failed("Trusted root"))
    }

    @Test
    fun revokedIntermediateIsRejected() {
        val serial = fake.intermediateCert.serialNumber.toString(16)
        val revocation = RevocationChecker(
            liveFetchEnabled = false,
            snapshotLoader = { """{"entries":{"$serial":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}""" },
        )
        assertTrue(verifySigning(Params(challenge), verifier(revocation = revocation)).failed("Revocation status"))
    }

    @Test
    fun leafNotSignedByIntermediateIsRejected() {
        val chain = fake.chain(FakeAttestation.ecKeyPair().public, Params(challenge), signer = FakeAttestation.ecKeyPair().private)
        assertTrue(verifier().verifyKey(KeyRole.SIGNING, chain, challenge).failed("Certificate chain"))
    }

    @Test
    fun singleCertificateChainIsRejected() {
        val chain = fake.chain(FakeAttestation.ecKeyPair().public, Params(challenge)).take(1)
        assertTrue(verifier().verifyKey(KeyRole.SIGNING, chain, challenge).failed("Certificate chain"))
    }

    @Test
    fun wrappingKeyNeedsDeclaredPurpose() {
        val rsa = FakeAttestation.rsaKeyPair().public
        val wrapChain = fake.chain(rsa, Params(challenge, algorithm = 1, keySize = 2048, purposes = setOf(5)))
        val ok = verifier().verifyKey(KeyRole.WRAPPING, wrapChain, challenge, WrappingKeyPurpose.WRAP_KEY)
        assertFalse(ok.failed("Key properties"))
        val mismatch = verifier().verifyKey(KeyRole.WRAPPING, wrapChain, challenge, WrappingKeyPurpose.DECRYPT)
        assertTrue(mismatch.failed("Key properties"))
    }

    @Test
    fun lenientDemoPolicyAcceptsSoftwareAttestation() {
        val lenient = AttestationPolicy.demoLenient(FakeAttestation.PACKAGE, setOf(Codec.hex(FakeAttestation.SIGNER_DIGEST)))
        val r = verifySigning(Params(challenge, securityLevel = 0, deviceLocked = false), verifier(p = lenient))
        assertEquals(Verdict.TRUSTED, r.verdict())
    }

    @Test
    fun bundledTrustStoreAndSnapshotLoad() {
        val anchors = TrustAnchors.loadDefault()
        assertEquals(2, anchors.anchors.count { it.type == RootType.GOOGLE })
        val snapshot = javaClass.classLoader!!.getResourceAsStream("trust/revocation_status_snapshot.json")!!
            .bufferedReader().readText()
        assertTrue(RevocationChecker.parse(snapshot).size > 1000)
    }
}
