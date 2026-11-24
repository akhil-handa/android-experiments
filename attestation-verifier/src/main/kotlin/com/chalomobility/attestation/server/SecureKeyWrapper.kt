package com.chalomobility.attestation.server

import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * Builds the `SecureKeyWrapper` blob that Android Keystore imports via `KeyStore.WrappedKeyEntry` (API 28+).
 * The plaintext key is decrypted **inside** the device's secure hardware and never reaches app memory.
 *
 * Format (AOSP `ImportWrappedKeyTest`, hardware/interfaces keymaster `IKeymasterDevice.importWrappedKey`):
 * ```
 * SecureKeyWrapper ::= SEQUENCE {
 *     version                INTEGER,        -- 0
 *     encryptedTransportKey  OCTET STRING,   -- RSA-OAEP(SHA-256, MGF1-SHA-1) of an ephemeral AES-256 key
 *     initializationVector   OCTET STRING,   -- 12-byte GCM IV
 *     keyDescription         KeyDescription, -- also the GCM AAD
 *     encryptedKey           OCTET STRING,   -- AES-GCM ciphertext of the key material
 *     tag                    OCTET STRING    -- 16-byte GCM tag
 * }
 * KeyDescription ::= SEQUENCE { keyFormat INTEGER, authorizationList AuthorizationList }
 * ```
 * The Android framework uses an all-zero masking key, so the key material is not XOR-masked.
 */
object SecureKeyWrapper {
    private const val WRAPPED_FORMAT_VERSION = 0
    private const val KM_KEY_FORMAT_RAW = 3
    private const val GCM_TAG_BITS = 128

    // Keymaster tags/values for the imported key's authorization list.
    private const val TAG_PURPOSE = 1
    private const val TAG_ALGORITHM = 2
    private const val TAG_KEY_SIZE = 3
    private const val TAG_BLOCK_MODE = 4
    private const val TAG_PADDING = 6
    private const val TAG_MIN_MAC_LENGTH = 8
    private const val TAG_NO_AUTH_REQUIRED = 503
    private const val KM_PURPOSE_ENCRYPT = 0
    private const val KM_PURPOSE_DECRYPT = 1
    private const val KM_ALGORITHM_AES = 32
    private const val KM_MODE_GCM = 32
    private const val KM_PAD_NONE = 1

    /** Same parameters on server and device: OAEP with SHA-256 digest and MGF1-SHA-1 (Keystore's MGF1 default). */
    val OAEP_SPEC = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    /** Authorization list for an AES-GCM encrypt/decrypt key (no user authentication, 128-bit min tag). */
    fun aesGcmAuthorizationList(keySizeBits: Int): DERSequence {
        val v = ASN1EncodableVector()
        v.add(DERTaggedObject(true, TAG_PURPOSE, intSet(KM_PURPOSE_ENCRYPT, KM_PURPOSE_DECRYPT)))
        v.add(DERTaggedObject(true, TAG_ALGORITHM, ASN1Integer(KM_ALGORITHM_AES.toLong())))
        v.add(DERTaggedObject(true, TAG_KEY_SIZE, ASN1Integer(keySizeBits.toLong())))
        v.add(DERTaggedObject(true, TAG_BLOCK_MODE, intSet(KM_MODE_GCM)))
        v.add(DERTaggedObject(true, TAG_PADDING, intSet(KM_PAD_NONE)))
        v.add(DERTaggedObject(true, TAG_MIN_MAC_LENGTH, ASN1Integer(GCM_TAG_BITS.toLong())))
        v.add(DERTaggedObject(true, TAG_NO_AUTH_REQUIRED, DERNull.INSTANCE))
        return DERSequence(v)
    }

    fun wrap(
        keyMaterial: ByteArray,
        wrappingKey: PublicKey,
        authorizationList: DERSequence = aesGcmAuthorizationList(keyMaterial.size * 8),
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        val description = DERSequence(
            ASN1EncodableVector().apply {
                add(ASN1Integer(KM_KEY_FORMAT_RAW.toLong()))
                add(authorizationList)
            },
        )

        val transportKey = ByteArray(32).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        try {
            val rsa = Cipher.getInstance("RSA/ECB/OAEPPadding")
            rsa.init(Cipher.ENCRYPT_MODE, wrappingKey, OAEP_SPEC)
            val encryptedTransportKey = rsa.doFinal(transportKey)

            val aes = Cipher.getInstance("AES/GCM/NoPadding")
            aes.init(Cipher.ENCRYPT_MODE, SecretKeySpec(transportKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            aes.updateAAD(description.getEncoded(ASN1Encoding.DER))
            val sealed = aes.doFinal(keyMaterial)
            // JCE appends the tag to the ciphertext; the wrapper keeps them separate.
            val tagLen = GCM_TAG_BITS / 8
            val encryptedKey = sealed.copyOfRange(0, sealed.size - tagLen)
            val tag = sealed.copyOfRange(sealed.size - tagLen, sealed.size)

            val wrapper = ASN1EncodableVector().apply {
                add(ASN1Integer(WRAPPED_FORMAT_VERSION.toLong()))
                add(DEROctetString(encryptedTransportKey))
                add(DEROctetString(iv))
                add(description)
                add(DEROctetString(encryptedKey))
                add(DEROctetString(tag))
            }
            return DERSequence(wrapper).getEncoded(ASN1Encoding.DER)
        } finally {
            transportKey.fill(0)
        }
    }

    /** Field sizes of a wrapper, for logging (no secret material). */
    fun describe(wrapped: ByteArray): String {
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(wrapped))
        fun len(i: Int) = DEROctetString.getInstance(seq.getObjectAt(i)).octets.size
        return "SecureKeyWrapper v${ASN1Integer.getInstance(seq.getObjectAt(0)).value}: " +
            "encryptedTransportKey=${len(1)}B, iv=${len(2)}B, encryptedKey=${len(4)}B, tag=${len(5)}B, total=${wrapped.size}B"
    }

    private fun intSet(vararg values: Int) =
        DERSet(ASN1EncodableVector().apply { values.forEach { add(ASN1Integer(it.toLong())) } })
}
