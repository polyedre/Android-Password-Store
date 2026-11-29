/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.data.crypto

import android.content.SharedPreferences
import app.passwordstore.crypto.AgeCryptoHandler
import app.passwordstore.crypto.AgeDecryptOptions
import app.passwordstore.crypto.AgeEncryptOptions
import app.passwordstore.crypto.AgeKey
import app.passwordstore.crypto.AgeKeyManager
import app.passwordstore.crypto.AgeKeyUtils
import app.passwordstore.crypto.AgeRecipient
import app.passwordstore.crypto.PGPDecryptOptions
import app.passwordstore.crypto.PGPEncryptOptions
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.crypto.PGPKeyManager
import app.passwordstore.crypto.PGPainlessCryptoHandler
import app.passwordstore.injection.prefs.SettingsPreferences
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.settings.PreferenceKeys
import com.github.michaelbull.result.andThen
import com.github.michaelbull.result.filterValues
import com.github.michaelbull.result.map
import com.github.michaelbull.result.mapBoth
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import javax.inject.Inject
import kotlinx.coroutines.withContext

class CryptoRepository
@Inject
constructor(
  private val pgpKeyManager: PGPKeyManager,
  private val pgpCryptoHandler: PGPainlessCryptoHandler,
  private val ageKeyManager: AgeKeyManager,
  private val ageCryptoHandler: AgeCryptoHandler,
  private val dispatcherProvider: DispatcherProvider,
  @SettingsPreferences private val settings: SharedPreferences,
) {

  suspend fun hasKeys(): Boolean {
    return withContext(dispatcherProvider.io()) {
      pgpKeyManager.getAllKeys().mapBoth(success = { it.isNotEmpty() }, failure = { false })
    }
  }

  suspend fun isPasswordProtected(identifiers: List<PGPIdentifier>): Boolean {
    val keys = identifiers.map { pgpKeyManager.getKeyById(it) }.filterValues()
    return pgpCryptoHandler.isPassphraseProtected(keys)
  }

  suspend fun decrypt(
    password: String,
    identities: List<PGPIdentifier>,
    message: ByteArrayInputStream,
    out: ByteArrayOutputStream,
  ) =
    withContext(dispatcherProvider.io()) {
      val keys = identities.map { id -> pgpKeyManager.getKeyById(id) }.filterValues()
      val decryptionOptions = PGPDecryptOptions.Builder().build()
      pgpCryptoHandler.decrypt(keys, password, message, out, decryptionOptions).map { out }
    }

  suspend fun encrypt(
    identities: List<PGPIdentifier>,
    content: ByteArrayInputStream,
    out: ByteArrayOutputStream,
  ) =
    withContext(dispatcherProvider.io()) {
      val encryptionOptions =
        PGPEncryptOptions.Builder()
          .withAsciiArmor(settings.getBoolean(PreferenceKeys.ASCII_ARMOR, false))
          .build()
      val keys = identities.map { id -> pgpKeyManager.getKeyById(id) }.filterValues()
      pgpCryptoHandler.encrypt(keys, content, out, encryptionOptions).map { out }
    }

  /** Returns `true` if at least one age identity has been imported or generated. */
  suspend fun hasAgeIdentities(): Boolean =
    withContext(dispatcherProvider.io()) {
      ageKeyManager.getAllKeys().mapBoth(success = { it.isNotEmpty() }, failure = { false })
    }

  /** Returns `true` if any stored age identity needs a passphrase to be unlocked. */
  suspend fun isAgeIdentityPassphraseProtected(): Boolean =
    withContext(dispatcherProvider.io()) {
      ageKeyManager
        .getAllKeys()
        .mapBoth(success = { ageCryptoHandler.isPassphraseProtected(it) }, failure = { false })
    }

  /** Identities that must be unlocked with a fingerprint before [decryptAge] can use them. */
  suspend fun getWrappedAgeIdentities(): List<AgeKey> =
    withContext(dispatcherProvider.io()) {
      ageKeyManager
        .getAllKeys()
        .mapBoth(
          success = { keys -> keys.filter(AgeKeyUtils::isWrapped) },
          failure = { emptyList() },
        )
    }

  /**
   * Decrypts a passage `.age` entry with every stored age identity. Fingerprint-protected ones are
   * skipped unless the caller already unwrapped them into [unlockedIdentities].
   */
  suspend fun decryptAge(
    passphrase: String,
    message: ByteArrayInputStream,
    out: ByteArrayOutputStream,
    unlockedIdentities: List<AgeKey> = emptyList(),
  ) =
    withContext(dispatcherProvider.io()) {
      ageKeyManager.getAllKeys().andThen { stored ->
        val keys = stored.filterNot(AgeKeyUtils::isWrapped) + unlockedIdentities
        ageCryptoHandler.decrypt(keys, passphrase, message, out, AgeDecryptOptions()).map { out }
      }
    }

  /**
   * Encrypts [content] for passage. [recipients] come from the nearest `.age-recipients` file; when
   * there is none, passage encrypts to its own identities, so we fall back to ours.
   */
  suspend fun encryptAge(
    recipients: List<AgeRecipient>,
    content: ByteArrayInputStream,
    out: ByteArrayOutputStream,
  ) =
    withContext(dispatcherProvider.io()) {
      val targets =
        recipients.ifEmpty { ageKeyManager.getAllRecipients().mapBoth({ it }, { emptyList() }) }
      val options =
        AgeEncryptOptions.Builder()
          .withAsciiArmor(settings.getBoolean(PreferenceKeys.ASCII_ARMOR, false))
          .build()
      ageCryptoHandler.encryptToRecipients(targets, content, out, options).map { out }
    }
}
