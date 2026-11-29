/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.crypto.errors.InvalidRecipientException
import com.github.michaelbull.result.getError
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class AgeCryptoHandlerTest {

  private val handler = AgeCryptoHandler()
  private val identity = AgeKey(resource("identity"))
  private val otherIdentity = AgeKey(resource("other_identity"))
  private val protectedIdentity = AgeKey(resource("identity_protected"))
  private val plaintext = "hunter2\nusername: alice\n"

  @Test
  fun decryptsFileWrittenByAgeCli() {
    val out = ByteArrayOutputStream()
    val result =
      handler.decrypt(
        listOf(identity),
        "",
        resource("entry.age").inputStream(),
        out,
        AgeDecryptOptions(),
      )
    assertTrue(result.isOk, "${result.getError()}")
    assertEquals(plaintext, out.toString(Charsets.UTF_8))
  }

  @Test
  fun decryptsWithPassphraseProtectedIdentity() {
    assertTrue(handler.isPassphraseProtected(listOf(protectedIdentity)))
    assertFalse(handler.isPassphraseProtected(listOf(identity)))
    val out = ByteArrayOutputStream()
    val result =
      handler.decrypt(
        listOf(protectedIdentity),
        "correct horse",
        resource("entry.age").inputStream(),
        out,
        AgeDecryptOptions(),
      )
    assertTrue(result.isOk, "${result.getError()}")
    assertEquals(plaintext, out.toString(Charsets.UTF_8))
  }

  @Test
  fun wrongPassphraseIsReported() {
    val result =
      handler.decrypt(
        listOf(protectedIdentity),
        "wrong",
        resource("entry.age").inputStream(),
        ByteArrayOutputStream(),
        AgeDecryptOptions(),
      )
    assertIs<IncorrectPassphraseException>(result.getError())
  }

  @Test
  fun wrongIdentityFails() {
    val result =
      handler.decrypt(
        listOf(otherIdentity),
        "",
        resource("entry.age").inputStream(),
        ByteArrayOutputStream(),
        AgeDecryptOptions(),
      )
    assertTrue(result.isErr)
  }

  @Test
  fun encryptsToEveryRecipientInRecipientsFile() {
    val recipients =
      AgeKeyUtils.parseRecipientLines(resource("age-recipients").decodeToString().lines())
    assertEquals(2, recipients.size)
    val ciphertext = ByteArrayOutputStream()
    val encrypted =
      handler.encryptToRecipients(
        recipients,
        plaintext.byteInputStream(),
        ciphertext,
        AgeEncryptOptions.Builder().build(),
      )
    assertTrue(encrypted.isOk, "${encrypted.getError()}")
    for (key in listOf(identity, otherIdentity)) {
      val out = ByteArrayOutputStream()
      val result =
        handler.decrypt(
          listOf(key),
          "",
          ciphertext.toByteArray().inputStream(),
          out,
          AgeDecryptOptions(),
        )
      assertTrue(result.isOk, "${result.getError()}")
      assertEquals(plaintext, out.toString(Charsets.UTF_8))
    }
  }

  @Test
  fun encryptToOwnIdentitiesRoundTrips() {
    val ciphertext = ByteArrayOutputStream()
    val options = AgeEncryptOptions.Builder().withAsciiArmor(true).build()
    assertTrue(
      handler.encrypt(listOf(identity), plaintext.byteInputStream(), ciphertext, options).isOk
    )
    assertTrue(ciphertext.toString(Charsets.UTF_8).startsWith("-----BEGIN AGE ENCRYPTED FILE-----"))
    val out = ByteArrayOutputStream()
    handler.decrypt(
      listOf(identity),
      "",
      ciphertext.toByteArray().inputStream(),
      out,
      AgeDecryptOptions(),
    )
    assertEquals(plaintext, out.toString(Charsets.UTF_8))
  }

  @Test
  fun unsupportedRecipientIsRejectedInsteadOfSkipped() {
    val result =
      handler.encryptToRecipients(
        listOf(AgeRecipient("age1yubikey1qwertyuiop")),
        plaintext.byteInputStream(),
        ByteArrayOutputStream(),
        AgeEncryptOptions.Builder().build(),
      )
    assertIs<InvalidRecipientException>(result.getError())
  }

  @Test
  fun generatedProtectedIdentityRoundTrips() {
    val (key, recipient) = AgeKeyUtils.generate("s3cret")
    assertTrue(AgeKeyUtils.isPassphraseProtected(key))
    val ciphertext = ByteArrayOutputStream()
    handler.encryptToRecipients(
      listOf(recipient),
      plaintext.byteInputStream(),
      ciphertext,
      AgeEncryptOptions.Builder().build(),
    )
    val out = ByteArrayOutputStream()
    val result =
      handler.decrypt(
        listOf(key),
        "s3cret",
        ciphertext.toByteArray().inputStream(),
        out,
        AgeDecryptOptions(),
      )
    assertTrue(result.isOk, "${result.getError()}")
    assertEquals(plaintext, out.toString(Charsets.UTF_8))
  }

  @Test
  fun canHandleAgeFiles() {
    assertTrue(handler.canHandle("example.com/alice.age"))
    assertFalse(handler.canHandle("example.com/alice.gpg"))
  }
}

internal fun resource(name: String): ByteArray =
  requireNotNull(AgeCryptoHandlerTest::class.java.classLoader.getResource(name)).readBytes()
