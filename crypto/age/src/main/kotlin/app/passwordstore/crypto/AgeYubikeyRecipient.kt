/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import kage.Recipient
import kage.format.AgeStanza
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.ECPoint
import org.bouncycastle.util.BigIntegers

/**
 * Encrypt-only support for [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)
 * recipients (`age1yubikey1...`), so that entries can be saved for a YubiKey without the plugin.
 *
 * Mirrors the plugin's `piv-p256` recipient stanza (src/format.rs, src/p256.rs at v0.5.1):
 * - recipient: Bech32 (not Bech32m) with HRP `age1yubikey` over the 33 byte compressed SEC-1 P-256
 *   public key.
 * - stanza: `-> piv-p256 <tag> <epk>` where tag is the first 4 bytes of SHA-256(compressed
 *   recipient) and epk the compressed ephemeral public key, both unpadded standard base64.
 * - wrap key: HKDF-SHA-256(ikm = ECDH x coordinate, salt = epk || recipient, info = "piv-p256").
 * - body: ChaCha20-Poly1305 of the file key under the wrap key with an all-zero nonce.
 *
 * Decryption needs the YubiKey itself and is not supported here.
 */
public class AgeYubikeyRecipient private constructor(private val point: ECPoint) : Recipient {

  /** Compressed SEC-1 encoding of the recipient's public key. */
  public val compressed: ByteArray
    get() = point.getEncoded(true)

  /** The 4 byte stanza tag that lets the plugin pick the right YubiKey slot. */
  public val tag: ByteArray
    get() = MessageDigest.getInstance("SHA-256").digest(compressed).copyOf(TAG_BYTES)

  override fun wrap(fileKey: ByteArray): List<AgeStanza> {
    val generator = ECKeyPairGenerator()
    generator.init(ECKeyGenerationParameters(DOMAIN, SecureRandom()))
    val ephemeral = generator.generateKeyPair()
    val esk = ephemeral.private as ECPrivateKeyParameters
    val epk = (ephemeral.public as ECPublicKeyParameters).q.getEncoded(true)
    val wrapKey = wrapKey(sharedSecret(esk.d, point), epk, compressed)
    val body = aead(encrypt = true, wrapKey, fileKey)
    return listOf(AgeStanza(STANZA_TAG, listOf(base64(tag), base64(epk)), body))
  }

  /** Returns the `age1yubikey1...` string for this recipient. */
  public fun encodeToString(): String = Bech32.encode(HRP, compressed)

  override fun toString(): String = encodeToString()

  public companion object {
    /** Bech32 human readable part of YubiKey recipients. */
    public const val HRP: String = "age1yubikey"
    /** Recipient string prefix, i.e. the HRP and the Bech32 separator. */
    public const val PREFIX: String = "${HRP}1"
    /** Type of the recipient stanza written to age headers. */
    public const val STANZA_TAG: String = "piv-p256"

    internal const val TAG_BYTES = 4
    private const val COMPRESSED_POINT_BYTES = 33
    private const val SCALAR_BYTES = 32
    private const val KEY_BYTES = 32
    private const val MAC_BITS = 128
    private const val NONCE_BYTES = 12

    internal val DOMAIN: ECDomainParameters by lazy {
      ECDomainParameters(requireNotNull(ECNamedCurveTable.getByName("P-256")))
    }

    /** Whether [recipient] looks like a YubiKey recipient, regardless of its validity. */
    public fun matches(recipient: String): Boolean = recipient.trim().lowercase().startsWith(PREFIX)

    /**
     * Parses an `age1yubikey1...` recipient.
     *
     * @throws IllegalArgumentException if [recipient] is not a valid YubiKey recipient.
     */
    public fun parse(recipient: String): AgeYubikeyRecipient {
      val (hrp, data) = Bech32.decode(recipient.trim())
      require(hrp == HRP) { "Not an age1yubikey recipient" }
      return fromCompressed(data)
    }

    /** Builds a recipient from a compressed SEC-1 P-256 public key. */
    public fun fromCompressed(bytes: ByteArray): AgeYubikeyRecipient {
      require(
        bytes.size == COMPRESSED_POINT_BYTES && (bytes[0] == 2.toByte() || bytes[0] == 3.toByte())
      ) {
        "age1yubikey recipient is not a compressed P-256 point"
      }
      val point =
        try {
          DOMAIN.curve.decodePoint(bytes)
        } catch (e: IllegalArgumentException) {
          throw IllegalArgumentException("age1yubikey recipient is not a valid P-256 point", e)
        }
      require(point.isValid && !point.isInfinity) {
        "age1yubikey recipient is not a valid P-256 point"
      }
      return AgeYubikeyRecipient(point.normalize())
    }

    /** Raw ECDH output: the big-endian x coordinate of [secret] * [point], as the plugin uses. */
    internal fun sharedSecret(secret: BigInteger, point: ECPoint): ByteArray {
      val agreement = ECDHBasicAgreement()
      agreement.init(ECPrivateKeyParameters(secret, DOMAIN))
      val x = agreement.calculateAgreement(ECPublicKeyParameters(point, DOMAIN))
      return BigIntegers.asUnsignedByteArray(SCALAR_BYTES, x)
    }

    internal fun wrapKey(sharedSecret: ByteArray, epk: ByteArray, recipient: ByteArray): ByteArray {
      val hkdf = HKDFBytesGenerator(SHA256Digest())
      hkdf.init(HKDFParameters(sharedSecret, epk + recipient, STANZA_TAG.encodeToByteArray()))
      return ByteArray(KEY_BYTES).also { hkdf.generateBytes(it, 0, it.size) }
    }

    /** ChaCha20-Poly1305 with a zero nonce, like age_core's `aead_encrypt`/`aead_decrypt`. */
    internal fun aead(encrypt: Boolean, key: ByteArray, input: ByteArray): ByteArray {
      val cipher = ChaCha20Poly1305()
      cipher.init(encrypt, AEADParameters(KeyParameter(key), MAC_BITS, ByteArray(NONCE_BYTES)))
      val out = ByteArray(cipher.getOutputSize(input.size))
      val len = cipher.processBytes(input, 0, input.size, out, 0)
      val total = len + cipher.doFinal(out, len)
      return out.copyOf(total)
    }

    internal fun base64(bytes: ByteArray): String =
      Base64.getEncoder().withoutPadding().encodeToString(bytes)
  }
}

/**
 * Minimal BIP-173 Bech32 (not Bech32m) codec. Unlike BIP-173 it does not cap the string length at
 * 90 characters, matching the age specification.
 */
internal object Bech32 {
  private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  private const val CHECKSUM_LENGTH = 6
  private val GENERATORS = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

  fun encode(hrp: String, data: ByteArray): String {
    val values = convertBits(data.map { it.toInt() and 0xff }, 8, 5, pad = true)
    val checksum = createChecksum(hrp, values)
    return buildString {
      append(hrp)
      append('1')
      (values + checksum).forEach { append(CHARSET[it]) }
    }
  }

  fun decode(input: String): Pair<String, ByteArray> {
    require(input == input.lowercase() || input == input.uppercase()) { "Mixed case Bech32 string" }
    val str = input.lowercase()
    val separator = str.lastIndexOf('1')
    require(separator >= 1 && separator + CHECKSUM_LENGTH < str.length) {
      "Malformed Bech32 string"
    }
    val hrp = str.substring(0, separator)
    require(hrp.all { it.code in 33..126 }) { "Invalid Bech32 prefix" }
    val values =
      str.substring(separator + 1).map {
        val v = CHARSET.indexOf(it)
        require(v >= 0) { "Invalid Bech32 character" }
        v
      }
    require(polymod(hrpExpand(hrp) + values) == 1) { "Invalid Bech32 checksum" }
    val bytes = convertBits(values.dropLast(CHECKSUM_LENGTH), 5, 8, pad = false)
    return hrp to ByteArray(bytes.size) { bytes[it].toByte() }
  }

  private fun polymod(values: List<Int>): Int {
    var chk = 1
    for (v in values) {
      val top = chk ushr 25
      chk = ((chk and 0x1ffffff) shl 5) xor v
      for (i in GENERATORS.indices) if ((top ushr i) and 1 == 1) chk = chk xor GENERATORS[i]
    }
    return chk
  }

  private fun hrpExpand(hrp: String): List<Int> =
    hrp.map { it.code ushr 5 } + 0 + hrp.map { it.code and 31 }

  private fun createChecksum(hrp: String, values: List<Int>): List<Int> {
    val mod = polymod(hrpExpand(hrp) + values + List(CHECKSUM_LENGTH) { 0 }) xor 1
    return List(CHECKSUM_LENGTH) { (mod ushr (5 * (5 - it))) and 31 }
  }

  private fun convertBits(data: List<Int>, from: Int, to: Int, pad: Boolean): List<Int> {
    var acc = 0
    var bits = 0
    val maxv = (1 shl to) - 1
    val maxAcc = (1 shl (from + to - 1)) - 1
    val out = ArrayList<Int>()
    for (value in data) {
      acc = ((acc shl from) or value) and maxAcc
      bits += from
      while (bits >= to) {
        bits -= to
        out.add((acc ushr bits) and maxv)
      }
    }
    if (pad) {
      if (bits > 0) out.add((acc shl (to - bits)) and maxv)
    } else {
      require(bits < from && ((acc shl (to - bits)) and maxv) == 0) { "Invalid Bech32 padding" }
    }
    return out
  }
}
