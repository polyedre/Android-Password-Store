/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import app.passwordstore.crypto.errors.CryptoHandlerException
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.NoKeysProvidedException
import app.passwordstore.crypto.errors.UnknownError
import com.github.michaelbull.result.Result
import com.github.michaelbull.result.andThen
import com.github.michaelbull.result.mapError
import com.github.michaelbull.result.runCatching
import java.io.InputStream
import java.io.OutputStream
import javax.inject.Inject
import kage.Age

/**
 * [CryptoHandler] for passage stores, backed by
 * [kage](https://github.com/android-password-store/kage).
 *
 * Decryption uses the identities held in [AgeKey]s. Encryption via [encrypt] targets the recipients
 * derived from the given identities, which mirrors passage's fallback when no `.age-recipients`
 * file exists. Use [encryptToRecipients] to honour a `.age-recipients` file.
 */
public class AgeCryptoHandler @Inject constructor() :
  CryptoHandler<AgeKey, AgeEncryptOptions, AgeDecryptOptions> {

  override fun decrypt(
    keys: List<AgeKey>,
    passphrase: String,
    ciphertextStream: InputStream,
    outputStream: OutputStream,
    options: AgeDecryptOptions,
  ): Result<Unit, CryptoHandlerException> =
    runCatching {
        if (keys.isEmpty()) throw NoKeysProvidedException
        val identities = keys.flatMap { AgeKeyUtils.parseIdentities(it, passphrase) }
        Age.decryptStream(identities, ciphertextStream, outputStream)
      }
      .mapError(::mapError)

  override fun encrypt(
    keys: List<AgeKey>,
    plaintextStream: InputStream,
    outputStream: OutputStream,
    options: AgeEncryptOptions,
  ): Result<Unit, CryptoHandlerException> =
    runCatching {
        if (keys.isEmpty()) throw NoKeysProvidedException
        // Recipients of plaintext identities can be derived without a passphrase. Protected
        // identities must be paired with their stored public recipients by the caller instead.
        require(keys.none(AgeKeyUtils::isPassphraseProtected)) {
          "Cannot derive recipients from a passphrase protected identity"
        }
        AgeKeyUtils.recipientsOf(keys.flatMap { AgeKeyUtils.parseIdentities(it, "") })
      }
      .mapError(::mapError)
      .andThen { recipients ->
        encryptToRecipients(recipients, plaintextStream, outputStream, options)
      }

  /** Encrypts [plaintextStream] to every one of [recipients], as listed in `.age-recipients`. */
  public fun encryptToRecipients(
    recipients: List<AgeRecipient>,
    plaintextStream: InputStream,
    outputStream: OutputStream,
    options: AgeEncryptOptions,
  ): Result<Unit, CryptoHandlerException> =
    runCatching {
        if (recipients.isEmpty()) throw NoKeysProvidedException
        val kageRecipients = AgeKeyUtils.toKageRecipients(recipients)
        Age.encryptStream(
          kageRecipients,
          plaintextStream,
          outputStream,
          generateArmor = options.isOptionEnabled(AgeEncryptOptions.ASCII_ARMOR),
        )
      }
      .mapError(::mapError)

  override fun canHandle(fileName: String): Boolean = fileName.endsWith(".$FILE_EXTENSION")

  override fun isPassphraseProtected(keys: List<AgeKey>): Boolean =
    keys.any(AgeKeyUtils::isPassphraseProtected)

  private fun mapError(error: Throwable): CryptoHandlerException =
    when (error) {
      is CryptoHandlerException -> error
      is InvalidKeyException -> UnknownError(error, "Invalid age identity")
      else -> UnknownError(error)
    }

  public companion object {
    /** Extension used by passage for encrypted entries. */
    public const val FILE_EXTENSION: String = "age"
    /** passage's per-directory recipients file. */
    public const val RECIPIENTS_FILE: String = ".age-recipients"
  }
}
