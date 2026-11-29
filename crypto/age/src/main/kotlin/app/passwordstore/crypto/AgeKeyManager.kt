/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
@file:Suppress("BlockingMethodInNonBlockingContext")

package app.passwordstore.crypto

import androidx.annotation.VisibleForTesting
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.KeyAlreadyExistsException
import app.passwordstore.crypto.errors.KeyDeletionFailedException
import app.passwordstore.crypto.errors.KeyDirectoryUnavailableException
import app.passwordstore.crypto.errors.KeyNotFoundException
import com.github.michaelbull.result.Result
import com.github.michaelbull.result.coroutines.runSuspendCatching
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext

/**
 * Stores age identities in the app's private storage.
 *
 * Each identity is kept as `<id>.key` (the identity file exactly as imported or generated, possibly
 * passphrase protected) next to `<id>.pub`, which lists its public recipients. The sidecar lets the
 * app show and encrypt to a protected identity's recipient without asking for its passphrase.
 */
public class AgeKeyManager(filesDir: String, private val dispatcher: CoroutineDispatcher) :
  KeyManager<AgeKey, AgeRecipient> {

  private val keyDir = File(filesDir, KEY_DIR_NAME)

  /**
   * Adds a plaintext identity. Use the overload taking a passphrase for protected identities, since
   * their recipients cannot be derived otherwise.
   */
  override suspend fun addKey(key: AgeKey, replace: Boolean): Result<AgeKey, Throwable> =
    addKey(key, passphrase = "", replace = replace)

  /**
   * Adds [key], unlocking it with [passphrase] if it is protected. This both validates the
   * passphrase and records the identity's public recipients.
   */
  public suspend fun addKey(
    key: AgeKey,
    passphrase: String,
    replace: Boolean = false,
  ): Result<AgeKey, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        if (!AgeKeyUtils.looksLikeIdentityFile(key)) throw InvalidKeyException
        val recipients = AgeKeyUtils.recipientsOf(AgeKeyUtils.parseIdentities(key, passphrase))
        store(key, recipients, replace)
      }
    }

  /**
   * Adds an identity the app wrapped with a device-bound key (see [AgeKeyUtils.WRAPPED_MAGIC]). Its
   * [recipients] cannot be derived without unwrapping it, so the caller provides them.
   */
  public suspend fun addWrappedKey(
    key: AgeKey,
    recipients: List<AgeRecipient>,
    replace: Boolean = false,
  ): Result<AgeKey, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        if (!AgeKeyUtils.isWrapped(key)) throw InvalidKeyException
        store(key, recipients, replace)
      }
    }

  private fun store(key: AgeKey, recipients: List<AgeRecipient>, replace: Boolean): AgeKey {
    if (recipients.isEmpty()) throw InvalidKeyException
    val id = fileIdFor(recipients.first())
    val keyFile = File(keyDir, "$id.$KEY_EXTENSION")
    val pubFile = File(keyDir, "$id.$PUB_EXTENSION")
    if (keyFile.exists()) {
      if (!replace) throw KeyAlreadyExistsException(recipients.first().value)
      if (!keyFile.delete()) throw KeyDeletionFailedException
    }
    keyFile.writeBytes(key.contents)
    pubFile.writeText(recipients.joinToString(separator = "\n", postfix = "\n"))
    return key
  }

  override suspend fun removeKey(identifier: AgeRecipient): Result<Unit, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        val entry = entries().firstOrNull { identifier in it.recipients }
        entry ?: throw KeyNotFoundException(identifier.value)
        if (!entry.keyFile.delete()) throw KeyDeletionFailedException
        entry.pubFile.delete()
        Unit
      }
    }

  override suspend fun getKeyById(id: AgeRecipient): Result<AgeKey, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        val entry = entries().firstOrNull { id in it.recipients }
        entry?.key ?: throw KeyNotFoundException(id.value)
      }
    }

  override suspend fun getAllKeys(): Result<List<AgeKey>, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        entries().map { it.key }
      }
    }

  /** Returns the public recipients of every stored identity. */
  public suspend fun getAllRecipients(): Result<List<AgeRecipient>, Throwable> =
    withContext(dispatcher) {
      runSuspendCatching {
        if (!keyDirExists()) throw KeyDirectoryUnavailableException
        entries().flatMap { it.recipients }
      }
    }

  override suspend fun getKeyId(key: AgeKey): AgeRecipient? =
    withContext(dispatcher) {
      val stored = entries().firstOrNull { it.key.contents.contentEquals(key.contents) }
      stored?.recipients?.firstOrNull()
        ?: if (AgeKeyUtils.isPassphraseProtected(key) || AgeKeyUtils.isWrapped(key)) null
        else
          runCatching { AgeKeyUtils.parseIdentities(key, "") }
            .map { AgeKeyUtils.recipientsOf(it).firstOrNull() }
            .getOrNull()
    }

  private class Entry(val keyFile: File, val pubFile: File) {
    val key: AgeKey
      get() = AgeKey(keyFile.readBytes())

    val recipients: List<AgeRecipient>
      get() =
        if (pubFile.exists()) AgeKeyUtils.parseRecipientLines(pubFile.readLines()) else emptyList()
  }

  private fun entries(): List<Entry> =
    keyDir
      .listFiles { file -> file.extension == KEY_EXTENSION }
      .orEmpty()
      .sortedBy { it.name }
      .map { Entry(it, File(keyDir, "${it.nameWithoutExtension}.$PUB_EXTENSION")) }

  private fun keyDirExists(): Boolean = keyDir.exists() || keyDir.mkdirs()

  public companion object {
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal const val KEY_DIR_NAME: String = "age-identities"
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal const val KEY_EXTENSION: String = "key"
    private const val PUB_EXTENSION: String = "pub"

    /** Post-quantum recipients are too long for file names, so name files by a short hash. */
    @OptIn(ExperimentalStdlibApi::class)
    internal fun fileIdFor(recipient: AgeRecipient): String =
      MessageDigest.getInstance("SHA-256")
        .digest(recipient.value.encodeToByteArray())
        .toHexString()
        .take(FILE_ID_LENGTH)

    private const val FILE_ID_LENGTH = 24
  }
}
