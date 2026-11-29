/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import app.passwordstore.crypto.errors.InvalidRecipientException
import com.github.michaelbull.result.getError
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64
import kage.Age
import kage.Identity
import kage.errors.IncorrectIdentityException
import kage.format.AgeStanza
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class AgeYubikeyRecipientTest {

  private val handler = AgeCryptoHandler()
  private val plaintext = "hunter2\nusername: alice\n"
  private val options = AgeEncryptOptions.Builder().build()

  @Test
  fun parsesRealRecipient() {
    val recipient = AgeYubikeyRecipient.parse(REAL_RECIPIENT)
    assertEquals(33, recipient.compressed.size)
    assertEquals(REAL_RECIPIENT, recipient.encodeToString())
    // Tag written by age-plugin-yubikey 0.5.1 in the piv-p256 stanzas of the real store.
    assertEquals("z3zEUg", AgeYubikeyRecipient.base64(recipient.tag))
  }

  @Test
  fun parsesRecipientLinesOfStore() {
    val lines =
      listOf(
        "# laptop",
        "age1qayyl9hemsk8tjndn6z7qdwq8favmdwjmpvqnfrrtfne0vqet9ls8qeny2",
        "",
        "  $REAL_RECIPIENT  ",
      )
    val kage = AgeKeyUtils.toKageRecipients(AgeKeyUtils.parseRecipientLines(lines))
    assertEquals(2, kage.size)
    assertIs<AgeYubikeyRecipient>(kage[1])
  }

  @Test
  fun rejectsCorruptedRecipient() {
    val corrupted = REAL_RECIPIENT.dropLast(1) + "q"
    assertFailsWith<IllegalArgumentException> { AgeYubikeyRecipient.parse(corrupted) }
    assertFailsWith<InvalidRecipientException> {
      AgeKeyUtils.toKageRecipients(listOf(AgeRecipient(corrupted)))
    }
  }

  @Test
  fun rejectsBech32mEncoding() {
    // Same payload with a Bech32m checksum must not be accepted, the plugin uses plain Bech32.
    val key = TestYubikeyIdentity.generate()
    val bech32m = Bech32mForTest.encode(AgeYubikeyRecipient.HRP, key.recipient.compressed)
    assertFailsWith<IllegalArgumentException> { AgeYubikeyRecipient.parse(bech32m) }
  }

  @Test
  fun otherPluginRecipientGivesClearError() {
    val error =
      assertFailsWith<InvalidRecipientException> {
        AgeKeyUtils.toKageRecipients(
          listOf(
            AgeRecipient("age1tpm1qg86fn5esp30u9h6jy6zvu9gcsvnac09vn8jzjxt8s3qtlcv5h2x287wm36")
          )
        )
      }
    assertTrue(error.message.orEmpty().contains("plugin 'tpm'"), "${error.message}")
  }

  @Test
  fun roundTripsWithSoftwareKey() {
    val key = TestYubikeyIdentity.generate()
    val recipient = AgeRecipient(key.recipient.encodeToString())
    assertTrue(recipient.value.startsWith("age1yubikey1"))
    val ciphertext = ByteArrayOutputStream()
    val result =
      handler.encryptToRecipients(
        listOf(recipient),
        plaintext.byteInputStream(),
        ciphertext,
        options,
      )
    assertTrue(result.isOk, "${result.getError()}")

    val header = ciphertext.toByteArray().decodeToString().lineSequence().toList()
    val stanza = header.single { it.startsWith("-> piv-p256 ") }.split(" ")
    assertEquals(4, stanza.size)
    assertEquals(AgeYubikeyRecipient.base64(key.recipient.tag), stanza[2])
    assertEquals(44, stanza[3].length) // 33 bytes, unpadded

    val out = ByteArrayOutputStream()
    Age.decryptStream(listOf(key), ciphertext.toByteArray().inputStream(), out)
    assertEquals(plaintext, out.toString(Charsets.UTF_8))
  }

  @Test
  fun mixedRecipientsStillDecryptWithX25519Identity() {
    val key = TestYubikeyIdentity.generate()
    val recipients =
      AgeKeyUtils.parseRecipientLines(resource("age-recipients").decodeToString().lines()) +
        AgeRecipient(key.recipient.encodeToString())
    val ciphertext = ByteArrayOutputStream()
    val result =
      handler.encryptToRecipients(recipients, plaintext.byteInputStream(), ciphertext, options)
    assertTrue(result.isOk, "${result.getError()}")

    val out = ByteArrayOutputStream()
    val decrypted =
      handler.decrypt(
        listOf(AgeKey(resource("identity"))),
        "",
        ciphertext.toByteArray().inputStream(),
        out,
        AgeDecryptOptions(),
      )
    assertTrue(decrypted.isOk, "${decrypted.getError()}")
    assertEquals(plaintext, out.toString(Charsets.UTF_8))

    val viaYubikey = ByteArrayOutputStream()
    Age.decryptStream(listOf(key), ciphertext.toByteArray().inputStream(), viaYubikey)
    assertEquals(plaintext, viaYubikey.toString(Charsets.UTF_8))
  }

  /**
   * entry_yubikey.age was written by the reference implementation (age 1.2.1 invoking
   * age-plugin-yubikey 0.5.1, which wraps without hardware) to the laptop X25519 test recipient and
   * to [REFERENCE_RECIPIENT], whose private scalar is [REFERENCE_SCALAR].
   */
  @Test
  fun unwrapsFileWrappedByReferencePlugin() {
    val key = TestYubikeyIdentity(BigInteger(REFERENCE_SCALAR, 16))
    assertEquals(REFERENCE_RECIPIENT, key.recipient.encodeToString())
    val out = ByteArrayOutputStream()
    Age.decryptStream(listOf(key), resource("entry_yubikey.age").inputStream(), out)
    assertEquals(plaintext, out.toString(Charsets.UTF_8))

    val viaX25519 = ByteArrayOutputStream()
    val result =
      handler.decrypt(
        listOf(AgeKey(resource("identity"))),
        "",
        resource("entry_yubikey.age").inputStream(),
        viaX25519,
        AgeDecryptOptions(),
      )
    assertTrue(result.isOk, "${result.getError()}")
    assertEquals(plaintext, viaX25519.toString(Charsets.UTF_8))
  }

  /** Software stand-in for a YubiKey slot, unwrapping `piv-p256` stanzas per the plugin spec. */
  private class TestYubikeyIdentity(private val secret: BigInteger) : Identity {
    val recipient: AgeYubikeyRecipient =
      AgeYubikeyRecipient.fromCompressed(
        AgeYubikeyRecipient.DOMAIN.g.multiply(secret).normalize().getEncoded(true)
      )

    override fun unwrap(stanzas: List<AgeStanza>): ByteArray {
      val tag = AgeYubikeyRecipient.base64(recipient.tag)
      for (stanza in stanzas) {
        if (stanza.type != AgeYubikeyRecipient.STANZA_TAG || stanza.args.firstOrNull() != tag) {
          continue
        }
        require(stanza.args.size == 2 && stanza.body.size == 32)
        val epk = Base64.getDecoder().decode(stanza.args[1])
        require(epk.size == 33)
        val point = AgeYubikeyRecipient.DOMAIN.curve.decodePoint(epk)
        val shared = AgeYubikeyRecipient.sharedSecret(secret, point)
        val wrapKey = AgeYubikeyRecipient.wrapKey(shared, epk, recipient.compressed)
        return AgeYubikeyRecipient.aead(encrypt = false, wrapKey, stanza.body)
      }
      throw IncorrectIdentityException()
    }

    companion object {
      fun generate(): TestYubikeyIdentity {
        val n = AgeYubikeyRecipient.DOMAIN.n
        var d: BigInteger
        do {
          d = BigInteger(n.bitLength(), SecureRandom())
        } while (d.signum() == 0 || d >= n)
        return TestYubikeyIdentity(d)
      }
    }
  }

  /** Bech32m encoder, only used to check that such encodings are rejected. */
  private object Bech32mForTest {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private val GEN = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    fun encode(hrp: String, data: ByteArray): String {
      val values = ArrayList<Int>()
      var acc = 0
      var bits = 0
      for (b in data) {
        acc = ((acc shl 8) or (b.toInt() and 0xff)) and 0xfff
        bits += 8
        while (bits >= 5) {
          bits -= 5
          values.add((acc ushr bits) and 31)
        }
      }
      if (bits > 0) values.add((acc shl (5 - bits)) and 31)
      val expanded = hrp.map { it.code ushr 5 } + 0 + hrp.map { it.code and 31 }
      var chk = 1
      for (v in expanded + values + List(6) { 0 }) {
        val top = chk ushr 25
        chk = ((chk and 0x1ffffff) shl 5) xor v
        for (i in 0 until 5) if ((top ushr i) and 1 == 1) chk = chk xor GEN[i]
      }
      val mod = chk xor 0x2bc830a3
      val checksum = List(6) { (mod ushr (5 * (5 - it))) and 31 }
      return hrp + "1" + (values + checksum).joinToString("") { CHARSET[it].toString() }
    }
  }

  private companion object {
    const val REAL_RECIPIENT =
      "age1yubikey1qdl2jnzp34kslcskqmfjdawtdl0atyclpd63a7a8rp5x87t9gp3uc5uklyf"
    const val REFERENCE_RECIPIENT =
      "age1yubikey1qfeqallcl2dmqmkse7pz3wqrkshyf06x4twa9cx4v3rqhjsdd3zas9et8qt"
    // Test-only key: SHA-256("aps-yubikey-test-key") mod n. Never used for real data.
    const val REFERENCE_SCALAR = "f047f993fdf1e4a8d2a087a061e1050386197a86ed12ca4a7a01b6f0d58a7651"
  }
}
