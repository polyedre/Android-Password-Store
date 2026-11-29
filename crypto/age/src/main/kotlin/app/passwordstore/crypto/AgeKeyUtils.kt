/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.InvalidRecipientException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.time.temporal.ChronoUnit
import kage.Age
import kage.Identity
import kage.Recipient
import kage.crypto.mlkem.MlKem768X25519Identity
import kage.crypto.scrypt.ScryptIdentity
import kage.crypto.scrypt.ScryptRecipient
import kage.crypto.ssh.SshKey
import kage.crypto.x25519.X25519Identity

/** Helpers to parse and produce age identity and recipient files the same way passage does. */
public object AgeKeyUtils {

  private const val AGE_BINARY_MAGIC = "age-encryption.org/"
  private const val AGE_ARMOR_HEADER = "-----BEGIN AGE ENCRYPTED FILE-----"
  private const val X25519_IDENTITY_PREFIX = "AGE-SECRET-KEY-1"
  private const val MLKEM_IDENTITY_PREFIX = "AGE-SECRET-KEY-PQ-1"

  /**
   * Returns `true` if [key] is an age-encrypted identity file which needs a passphrase before the
   * identities inside of it can be used.
   */
  /**
   * Prefix of identities that the app stored encrypted with a device-bound key (e.g. one that needs
   * a fingerprint). Such identities can only be used after the platform unwraps them.
   */
  public const val WRAPPED_MAGIC: String = "APS-AGE-WRAPPED-V1\n"

  /** Whether [key] is an identity wrapped by the app, see [WRAPPED_MAGIC]. */
  public fun isWrapped(key: AgeKey): Boolean {
    val magic = WRAPPED_MAGIC.encodeToByteArray()
    return key.contents.size > magic.size &&
      key.contents.copyOfRange(0, magic.size).contentEquals(magic)
  }

  public fun isPassphraseProtected(key: AgeKey): Boolean {
    val head =
      key.contents.copyOfRange(0, minOf(key.contents.size, 64)).decodeToString().trimStart()
    return head.startsWith(AGE_BINARY_MAGIC) || head.startsWith(AGE_ARMOR_HEADER)
  }

  /**
   * Parses the identities contained in [key], decrypting it with [passphrase] first if it is
   * passphrase protected.
   *
   * @throws IncorrectPassphraseException if the passphrase does not decrypt the identity file.
   * @throws InvalidKeyException if no usable identity could be read.
   */
  public fun parseIdentities(key: AgeKey, passphrase: String): List<Identity> {
    val plaintext =
      if (isPassphraseProtected(key)) {
        try {
          val out = ByteArrayOutputStream()
          Age.decryptStream(
            listOf(ScryptIdentity(passphrase.encodeToByteArray())),
            ByteArrayInputStream(key.contents),
            out,
          )
          out.toByteArray()
        } catch (@Suppress("TooGenericExceptionCaught") e: Exception) {
          // kage reports a wrong passphrase as a ScryptIdentityException wrapping the AEAD failure.
          throw IncorrectPassphraseException(e)
        }
      } else {
        key.contents
      }
    return try {
      Age.parseIdentities(plaintext.inputStream().bufferedReader())
    } catch (@Suppress("SwallowedException", "TooGenericExceptionCaught") e: Exception) {
      // Deliberately drop the cause: kage errors can embed secret key material.
      throw InvalidKeyException
    }
  }

  /** Returns the recipients (public keys) corresponding to each of [identities]. */
  public fun recipientsOf(identities: List<Identity>): List<AgeRecipient> =
    identities.mapNotNull { identity ->
      when (identity) {
        is X25519Identity -> AgeRecipient(identity.recipient().encodeToString())
        is MlKem768X25519Identity -> AgeRecipient(identity.recipient().encodeToString())
        else -> null
      }
    }

  /**
   * Parses the lines of a passage `.age-recipients` file. Blank lines and `#` comments are ignored.
   */
  public fun parseRecipientLines(lines: List<String>): List<AgeRecipient> =
    lines.map(String::trim).filter { it.isNotEmpty() && !it.startsWith("#") }.map(::AgeRecipient)

  /**
   * Converts [recipients] into kage [Recipient]s. Besides native age and SSH recipients, YubiKey
   * recipients (`age1yubikey1...`) are supported for encryption. Other age plugin recipients are
   * rejected rather than skipped: silently dropping one would produce a file that recipient cannot
   * decrypt.
   *
   * @throws InvalidRecipientException for any recipient that cannot be used.
   */
  public fun toKageRecipients(recipients: List<AgeRecipient>): List<Recipient> =
    recipients.map { recipient ->
      val line = recipient.value.trim()
      try {
        when {
          line.startsWith("ssh-") -> SshKey.parseRecipient(line)
          AgeYubikeyRecipient.matches(line) -> AgeYubikeyRecipient.parse(line)
          else -> parseNativeRecipient(line)
        }
      } catch (@Suppress("TooGenericExceptionCaught") e: Exception) {
        throw InvalidRecipientException(line, e)
      }
    }

  private fun parseNativeRecipient(line: String): Recipient =
    try {
      Age.parseRecipients(line.reader().buffered()).single()
    } catch (@Suppress("TooGenericExceptionCaught") e: Exception) {
      // Not something kage understands natively. If it is an age plugin recipient, say so.
      val plugin = pluginName(line) ?: throw e
      throw UnsupportedOperationException(
        "Recipients of the age plugin '$plugin' are not supported, only age1yubikey is",
        e,
      )
    }

  /** Returns the plugin name of an `age1<name>1...` plugin recipient, or null. */
  private fun pluginName(line: String): String? =
    PLUGIN_RECIPIENT.matchEntire(line.lowercase())?.groupValues?.get(1)

  private val PLUGIN_RECIPIENT = Regex("age1([a-z0-9._+-]+)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+")

  /**
   * Generates a new X25519 identity file in the same format as `age-keygen`. If [passphrase] is
   * non-empty the identity file is encrypted with it (scrypt), which passage and `age -d -i`
   * transparently support.
   */
  public fun generate(passphrase: String?): Pair<AgeKey, AgeRecipient> {
    val identity = X25519Identity.new()
    val recipient = AgeRecipient(identity.recipient().encodeToString())
    val created = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val text =
      buildString {
          appendLine("# created: $created")
          appendLine("# public key: ${recipient.value}")
          appendLine(identity.encodeToString())
        }
        .encodeToByteArray()
    if (passphrase.isNullOrEmpty()) return AgeKey(text) to recipient
    val out = ByteArrayOutputStream()
    Age.encryptStream(
      listOf(ScryptRecipient(passphrase.encodeToByteArray())),
      ByteArrayInputStream(text),
      out,
      generateArmor = true,
    )
    return AgeKey(out.toByteArray()) to recipient
  }

  /** Quick structural check that [key] looks like an age identity file. */
  public fun looksLikeIdentityFile(key: AgeKey): Boolean {
    if (isPassphraseProtected(key)) return true
    return key.contents.decodeToString().lineSequence().map(String::trim).any {
      it.startsWith(X25519_IDENTITY_PREFIX) || it.startsWith(MLKEM_IDENTITY_PREFIX)
    }
  }
}
