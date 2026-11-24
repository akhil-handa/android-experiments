package com.chalomobility.attestation

import com.chalomobility.attestation.FakeAttestation.Params
import com.chalomobility.attestation.model.DeviceInfo
import com.chalomobility.attestation.model.KeyDeliveryMode
import com.chalomobility.attestation.model.KeyProvisioningRequest
import com.chalomobility.attestation.model.KeyProvisioningResponse
import com.chalomobility.attestation.model.ProvisioningStatus
import com.chalomobility.attestation.model.RegistrationRequest
import com.chalomobility.attestation.model.RegistrationResponse
import com.chalomobility.attestation.model.RegistrationStatus
import com.chalomobility.attestation.model.WrappingKeyPurpose
import com.chalomobility.attestation.server.MockAttestationServer
import com.chalomobility.attestation.server.SecureKeyWrapper
import com.chalomobility.attestation.verifier.AttestationPolicy
import com.chalomobility.attestation.verifier.Codec
import com.chalomobility.attestation.verifier.RevocationChecker
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class MockAttestationServerTest {

    private val fake = FakeAttestation()
    private val logs = StringBuilder()
    private val server = MockAttestationServer(
        policy = AttestationPolicy.strict(FakeAttestation.PACKAGE, setOf(Codec.hex(FakeAttestation.SIGNER_DIGEST))),
        anchors = fake.anchors,
        revocation = RevocationChecker(liveFetchEnabled = false, snapshotLoader = { """{"entries":{}}""" }),
        logger = { logs.appendLine(it) },
    )
    private val deviceInfo = DeviceInfo("SUNMI", "SUNMI", "P2", "P2", "P2", 30, "11", "2026-05-05", false, FakeAttestation.PACKAGE)

    private class Device(val signing: KeyPair, val wrapping: KeyPair, val request: RegistrationRequest)

    private fun device(
        purpose: WrappingKeyPurpose,
        challengeId: String? = null,
        nonce: ByteArray? = null,
        signWith: PrivateKey? = null,
    ): Device {
        val challenge = if (challengeId == null) server.issueChallenge() else null
        val id = challengeId ?: challenge!!.challengeId
        val n = nonce ?: Codec.unb64(challenge!!.nonceB64)
        val signing = FakeAttestation.ecKeyPair()
        val wrapping = FakeAttestation.rsaKeyPair()
        val wrapPurpose = if (purpose == WrappingKeyPurpose.WRAP_KEY) 5 else 1
        val signingChain = fake.chain(signing.public, Params(n)).map(Codec::b64)
        val wrappingChain = fake.chain(wrapping.public, Params(n, algorithm = 1, keySize = 2048, purposes = setOf(wrapPurpose))).map(Codec::b64)
        val payload = RegistrationRequest.signedPayload(id, deviceInfo, signingChain, wrappingChain, purpose)
        val request = RegistrationRequest(id, deviceInfo, signingChain, wrappingChain, purpose, sign(signWith ?: signing.private, payload))
        return Device(signing, wrapping, request)
    }

    private fun sign(key: PrivateKey, payload: ByteArray) = Codec.b64(
        Signature.getInstance("SHA256withECDSA").run { initSign(key); update(payload); sign() },
    )

    private fun provisioningRequest(device: Device, reg: RegistrationResponse, secureImport: Boolean, nonce: String = "nonce-1"): KeyProvisioningRequest {
        val ts = System.currentTimeMillis()
        val payload = KeyProvisioningRequest.signedPayload(reg.deviceId!!, reg.deviceCredential!!, nonce, ts, secureImport)
        return KeyProvisioningRequest(reg.deviceId!!, reg.deviceCredential!!, nonce, ts, secureImport, sign(device.signing.private, payload))
    }

    @Test
    fun registersAndProvisionsViaSecureImport() {
        val device = device(WrappingKeyPurpose.WRAP_KEY)
        val reg = server.registerDevice(device.request)
        assertEquals(logs.toString(), RegistrationStatus.REGISTERED, reg.status)
        assertEquals(KeyDeliveryMode.SECURE_IMPORT, reg.keyDeliveryMode)
        assertEquals("TEE", reg.trustTier)

        val resp = server.provisionKeys(provisioningRequest(device, reg, secureImport = true))
        assertEquals(logs.toString(), ProvisioningStatus.OK, resp.status)
        assertEquals(KeyDeliveryMode.SECURE_IMPORT, resp.mode)

        // Unwrap the SecureKeyWrapper exactly as Keystore would and confirm the key-check ciphertext decrypts.
        val key = unwrapSecureKeyWrapper(Codec.unb64(resp.wrappedKeyB64!!), device.wrapping.private)
        assertKeyCheck(key, resp)
    }

    @Test
    fun registersAndProvisionsViaRsaOaepFallback() {
        val device = device(WrappingKeyPurpose.DECRYPT)
        val reg = server.registerDevice(device.request)
        assertEquals(RegistrationStatus.REGISTERED, reg.status)
        assertEquals(KeyDeliveryMode.RSA_OAEP, reg.keyDeliveryMode)

        val resp = server.provisionKeys(provisioningRequest(device, reg, secureImport = false))
        assertEquals(ProvisioningStatus.OK, resp.status)
        val key = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.DECRYPT_MODE, device.wrapping.private, SecureKeyWrapper.OAEP_SPEC)
            doFinal(Codec.unb64(resp.wrappedKeyB64!!))
        }
        assertKeyCheck(key, resp)
    }

    @Test
    fun reusedChallengeIsRejected() {
        val first = device(WrappingKeyPurpose.WRAP_KEY)
        assertEquals(RegistrationStatus.REGISTERED, server.registerDevice(first.request).status)
        val nonce = Codec.unb64(server.issueChallenge().nonceB64) // unrelated fresh nonce
        val replay = device(WrappingKeyPurpose.WRAP_KEY, challengeId = first.request.challengeId, nonce = nonce)
        assertEquals(RegistrationStatus.REJECTED, server.registerDevice(replay.request).status)
    }

    @Test
    fun requestNotSignedByAttestedKeyIsRejected() {
        val forged = device(WrappingKeyPurpose.WRAP_KEY, signWith = FakeAttestation.ecKeyPair().private)
        val reg = server.registerDevice(forged.request)
        assertEquals(RegistrationStatus.REJECTED, reg.status)
        assertNotNull(reg.reasons.firstOrNull { it.startsWith("Proof of possession") })
    }

    @Test
    fun replayedProvisioningRequestIsDenied() {
        val device = device(WrappingKeyPurpose.WRAP_KEY)
        val reg = server.registerDevice(device.request)
        val req = provisioningRequest(device, reg, secureImport = true)
        assertEquals(ProvisioningStatus.OK, server.provisionKeys(req).status)
        assertEquals(ProvisioningStatus.DENIED, server.provisionKeys(req).status)
    }

    @Test
    fun tamperedCredentialIsDenied() {
        val device = device(WrappingKeyPurpose.WRAP_KEY)
        val reg = server.registerDevice(device.request)
        val other = device(WrappingKeyPurpose.WRAP_KEY)
        val otherReg = server.registerDevice(other.request)
        // Device A presents device B's credential.
        val swapped = reg.copy(deviceCredential = otherReg.deviceCredential)
        assertEquals(ProvisioningStatus.DENIED, server.provisionKeys(provisioningRequest(device, swapped, true)).status)
    }

    private fun assertKeyCheck(key: ByteArray, resp: KeyProvisioningResponse) {
        val blob = Codec.unb64(resp.keyCheckCiphertextB64!!)
        val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, blob, 0, 12))
            doFinal(blob, 12, blob.size - 12)
        }
        assertArrayEquals(KeyProvisioningResponse.keyCheckPlaintext(resp.keyId!!), plain)
    }

    /** Reference unwrap of the SecureKeyWrapper format (what Keymaster does inside secure hardware). */
    private fun unwrapSecureKeyWrapper(der: ByteArray, wrappingKey: PrivateKey): ByteArray {
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der))
        fun octets(i: Int) = ASN1OctetString.getInstance(seq.getObjectAt(i)).octets
        val transportKey = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.DECRYPT_MODE, wrappingKey, SecureKeyWrapper.OAEP_SPEC)
            doFinal(octets(1))
        }
        val aad = seq.getObjectAt(3).toASN1Primitive().getEncoded(ASN1Encoding.DER)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(transportKey, "AES"), GCMParameterSpec(128, octets(2)))
            updateAAD(aad)
            doFinal(octets(4) + octets(5))
        }
    }
}
