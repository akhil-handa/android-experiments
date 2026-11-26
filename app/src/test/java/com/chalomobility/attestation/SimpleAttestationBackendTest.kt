package com.chalomobility.attestation

import com.chalomobility.attestation.FakeAttestation.Params
import com.chalomobility.attestation.simple.Evaluation
import com.chalomobility.attestation.simple.SimpleAttestationBackend
import com.chalomobility.attestation.simple.SimpleAttestationRequest
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.KeyDescriptionParser
import com.chalomobility.attestation.verifier.RevocationChecker
import com.chalomobility.attestation.verifier.RootType
import com.chalomobility.attestation.verifier.SecurityLevel
import com.chalomobility.attestation.verifier.TrustAnchors
import com.chalomobility.attestation.verifier.VerifiedBootState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class SimpleAttestationBackendTest {

    private val fake = FakeAttestation()
    private val noRevocations = RevocationChecker(liveFetchEnabled = false, snapshotLoader = { """{"entries":{}}""" })
    private val logs = StringBuilder()

    private fun backend(
        anchors: TrustAnchors = fake.anchors,
        revocation: RevocationChecker = noRevocations,
    ) = SimpleAttestationBackend(anchors, revocation, logger = { logs.appendLine(it) })

    /** Issues a challenge, builds a device chain for it with [tweak]ed params, and submits it. */
    private fun run(
        backend: SimpleAttestationBackend = backend(),
        signer: java.security.PrivateKey = fake.intermediateKey.private,
        tweak: (ByteArray) -> Params = { Params(it) },
    ) = backend.issueChallenge().let { challenge ->
        val chain = fake.chain(FakeAttestation.ecKeyPair().public, tweak(Codec.unb64(challenge.nonceB64)), signer)
        backend.verify(request(challenge.challengeId, chain))
    }

    private fun request(challengeId: String, chain: List<ByteArray>) =
        SimpleAttestationRequest(challengeId, chain.map(Codec::b64), "attested_key", "Ingenico", "APOS A8", 29, "10")

    private fun Evaluation.failed(name: String) = checks.any { it.name.startsWith(name) && it.required && !it.passed }

    @Test
    fun genuineDevicePassesBoth() {
        val result = run()
        assertTrue(logs.toString(), result.chain.passed)
        assertTrue(logs.toString(), result.deviceState.passed)
        assertTrue(result.trusted)
        assertTrue(result.received.any { it.contains("Attestation record") })
    }

    @Test
    fun forgedChainFailsChainButRecordStillEvaluated() {
        val result = run(signer = FakeAttestation.ecKeyPair().private)
        assertTrue(result.chain.failed("Signature leaf"))
        assertTrue("device state is evaluated independently", result.deviceState.passed)
        assertFalse(result.trusted)
    }

    @Test
    fun unknownRootFailsChainOnly() {
        val result = run(backend = backend(anchors = TrustAnchors(emptyList())))
        assertTrue(result.chain.failed("Trusted root"))
        assertTrue(result.deviceState.passed)
        assertFalse(result.trusted)
    }

    @Test
    fun revokedIntermediateFailsChain() {
        val serial = fake.intermediateCert.serialNumber.toString(16)
        val revocation = RevocationChecker(liveFetchEnabled = false, snapshotLoader = {
            """{"entries":{"$serial":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}"""
        })
        assertTrue(run(backend = backend(revocation = revocation)).chain.failed("Revocation"))
    }

    @Test
    fun unlockedBootloaderFailsDeviceStateOnly() {
        val result = run { Params(it, deviceLocked = false) }
        assertTrue(result.chain.passed)
        assertTrue(result.deviceState.failed("Bootloader locked"))
        assertFalse(result.trusted)
    }

    @Test
    fun unverifiedBootFailsDeviceState() = assertTrue(run { Params(it, bootState = 2) }.deviceState.failed("Verified boot"))

    @Test
    fun softwareKeyFailsDeviceState() = assertTrue(run { Params(it, securityLevel = 0) }.deviceState.failed("Security level"))

    @Test
    fun oldPatchLevelFailsDeviceState() = assertTrue(run { Params(it, osPatchLevel = 202312) }.deviceState.failed("OS patch level"))

    @Test
    fun wrongChallengeFailsDeviceState() =
        assertTrue(run { Params(ByteArray(32) { 9 }) }.deviceState.failed("Challenge"))

    @Test
    fun reusedChallengeFailsDeviceState() {
        val backend = backend()
        val challenge = backend.issueChallenge()
        val chain = fake.chain(FakeAttestation.ecKeyPair().public, Params(Codec.unb64(challenge.nonceB64)))
        assertTrue(backend.verify(request(challenge.challengeId, chain)).trusted)
        assertTrue(backend.verify(request(challenge.challengeId, chain)).deviceState.failed("Challenge"))
    }

    @Test
    fun singleCertificateFailsBoth() {
        val backend = backend()
        val challenge = backend.issueChallenge()
        val chain = fake.chain(FakeAttestation.ecKeyPair().public, Params(Codec.unb64(challenge.nonceB64))).take(1)
        val result = backend.verify(request(challenge.challengeId, chain))
        assertTrue(result.chain.failed("Chain length"))
        assertFalse(result.trusted)
    }

    @Test
    fun garbageInputFailsCleanly() {
        val backend = backend()
        val challenge = backend.issueChallenge()
        val result = backend.verify(SimpleAttestationRequest(challenge.challengeId, listOf("not-base64!!"), "k", "x", "y", 30, "11"))
        assertFalse(result.chain.passed)
        assertFalse(result.deviceState.passed)
    }

    @Test
    fun parserReadsAllFields() {
        val der = fake.chain(FakeAttestation.ecKeyPair().public, Params(ByteArray(32) { 42 }, brand = "INGENICO", model = "A8"))
        val leaf = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der[0])) as X509Certificate
        val desc = KeyDescriptionParser.parse(leaf)
        assertEquals(200, desc.attestationVersion)
        assertEquals(SecurityLevel.TRUSTED_ENVIRONMENT, desc.attestationSecurityLevel)
        assertEquals(VerifiedBootState.VERIFIED, desc.hardwareEnforced.rootOfTrust!!.verifiedBootState)
        assertEquals(202605, desc.hardwareEnforced.osPatchLevel)
        assertEquals("INGENICO", desc.hardwareEnforced.idBrand)
        assertEquals(FakeAttestation.PACKAGE, desc.softwareEnforced.attestationApplicationId!!.packageInfos.single().packageName)
    }

    @Test
    fun appIdPresentIsShownWithSigner() {
        val result = run()
        assertTrue(result.received.any { it.contains("App: ${FakeAttestation.PACKAGE}") })
        assertTrue(result.received.any { it.contains("signer SHA-256: ${Codec.hex(FakeAttestation.SIGNER_DIGEST)}") })
        assertTrue(result.deviceState.checks.single { it.name == "App identity" }.passed)
    }

    @Test
    fun missingAppIdIsStillShownWithReasonAndWarns() {
        val result = run { Params(it, includeAppId = false, attestationVersion = 2) }
        val app = result.received.single { it.trim().startsWith("App:") }
        assertTrue(app, app.contains("unavailable") && app.contains("attestation version 2 (Keymaster 3)"))
        assertTrue(result.received.any { it.trim().startsWith("signer SHA-256: unavailable") })
        val check = result.deviceState.checks.single { it.name == "App identity" }
        assertEquals("WARN", check.label)
        assertTrue("missing app ID must not fail the device", result.deviceState.passed)
    }

    @Test
    fun keymaster3RecordExplainsMissingKeymaster4Fields() {
        val received = run { Params(it, attestationVersion = 2) }.received
        assertTrue(received.any { it.contains("Vendor patch level: unavailable") && it.contains("Keymaster 4") })
        assertTrue(received.any { it.contains("Boot patch level: unavailable") })
    }

    @Test
    fun bundledTrustStoreAndSnapshotLoad() {
        assertEquals(2, TrustAnchors.loadDefault().anchors.count { it.type == RootType.GOOGLE })
        val snapshot = javaClass.classLoader!!.getResourceAsStream("trust/revocation_status_snapshot.json")!!
            .bufferedReader().readText()
        assertTrue(RevocationChecker.parse(snapshot).size > 1000)
    }
}
