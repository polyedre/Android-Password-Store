/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.viewmodel

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import app.passwordstore.crypto.AgeKey
import app.passwordstore.crypto.AgeKeyManager
import app.passwordstore.crypto.AgeKeyUtils
import app.passwordstore.crypto.AgeRecipient
import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.KeyAlreadyExistsException
import app.passwordstore.util.coroutines.DispatcherProvider
import com.github.michaelbull.result.getError
import com.github.michaelbull.result.mapBoth
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.toPersistentList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A stored age identity, as shown in the identity manager. */
data class AgeIdentityItem(
  val recipient: AgeRecipient,
  val isPassphraseProtected: Boolean,
  val isFingerprintProtected: Boolean = false,
)

/** Outcome of an add operation, rendered as a dialog by the screen. */
sealed interface AgeIdentityEvent {
  /** A new identity was created or imported; [recipient] must be shared with the other devices. */
  data class Added(val recipient: AgeRecipient, val generated: Boolean) : AgeIdentityEvent

  /** The imported file is protected; ask for its passphrase and retry. */
  data class NeedsPassphrase(val key: AgeKey, val isRetry: Boolean) : AgeIdentityEvent

  data class AlreadyExists(val key: AgeKey, val passphrase: String) : AgeIdentityEvent

  /** The file is not an age identity file. */
  data object InvalidIdentity : AgeIdentityEvent

  data class Failed(val message: String) : AgeIdentityEvent
}

@HiltViewModel
class AgeIdentityViewModel
@Inject
constructor(
  private val keyManager: AgeKeyManager,
  private val dispatcherProvider: DispatcherProvider,
) : ViewModel() {

  var identities: ImmutableList<AgeIdentityItem> by mutableStateOf(persistentListOf())
    private set

  var event: AgeIdentityEvent? by mutableStateOf(null)
    private set

  /** Whether an identity was added during this session, used as the activity result. */
  var addedIdentity: Boolean by mutableStateOf(false)
    private set

  init {
    refresh()
  }

  fun refresh() {
    viewModelScope.launch {
      val keys = keyManager.getAllKeys().mapBoth({ it }, { emptyList() })
      identities =
        keys
          .mapNotNull { key ->
            keyManager.getKeyId(key)?.let {
              AgeIdentityItem(
                it,
                isPassphraseProtected = AgeKeyUtils.isPassphraseProtected(key),
                isFingerprintProtected = AgeKeyUtils.isWrapped(key),
              )
            }
          }
          .toPersistentList()
    }
  }

  fun consumeEvent() {
    event = null
  }

  /** Generates a new identity on the device, protected by [passphrase] if it is not blank. */
  fun generate(passphrase: String) {
    viewModelScope.launch {
      val (key, recipient) =
        withContext(dispatcherProvider.io()) { AgeKeyUtils.generate(passphrase.ifBlank { null }) }
      add(key, passphrase, replace = false, generated = true, recipient = recipient)
    }
  }

  /**
   * Stores a freshly generated identity that the activity already wrapped with the
   * fingerprint-bound key, see [app.passwordstore.util.auth.AgeIdentityKeystore].
   */
  fun addFingerprintProtected(wrapped: AgeKey, recipient: AgeRecipient) {
    viewModelScope.launch {
      val error = keyManager.addWrappedKey(wrapped, listOf(recipient)).getError()
      event =
        if (error == null) {
          addedIdentity = true
          AgeIdentityEvent.Added(recipient, generated = true)
        } else {
          AgeIdentityEvent.Failed(error.message ?: error.javaClass.simpleName)
        }
      refresh()
    }
  }

  fun reportFailure(message: String) {
    event = AgeIdentityEvent.Failed(message)
  }

  /** Imports the identity file [bytes], e.g. a copy of `~/.passage/identities`. */
  fun import(bytes: ByteArray) {
    val key = AgeKey(bytes)
    if (!AgeKeyUtils.looksLikeIdentityFile(key)) {
      event = AgeIdentityEvent.InvalidIdentity
      return
    }
    if (AgeKeyUtils.isPassphraseProtected(key)) {
      event = AgeIdentityEvent.NeedsPassphrase(key, isRetry = false)
      return
    }
    viewModelScope.launch { add(key, passphrase = "", replace = false, generated = false) }
  }

  fun importWithPassphrase(key: AgeKey, passphrase: String, replace: Boolean = false) {
    viewModelScope.launch { add(key, passphrase, replace = replace, generated = false) }
  }

  fun delete(recipient: AgeRecipient) {
    viewModelScope.launch {
      keyManager.removeKey(recipient)
      refresh()
    }
  }

  private suspend fun add(
    key: AgeKey,
    passphrase: String,
    replace: Boolean,
    generated: Boolean,
    recipient: AgeRecipient? = null,
  ) {
    val error = keyManager.addKey(key, passphrase, replace).getError()
    event =
      when (error) {
        null -> {
          addedIdentity = true
          AgeIdentityEvent.Added(recipient ?: keyManager.getKeyId(key)!!, generated)
        }
        is IncorrectPassphraseException -> AgeIdentityEvent.NeedsPassphrase(key, isRetry = true)
        is KeyAlreadyExistsException -> AgeIdentityEvent.AlreadyExists(key, passphrase)
        is InvalidKeyException -> AgeIdentityEvent.InvalidIdentity
        else -> AgeIdentityEvent.Failed(error.message ?: error.javaClass.simpleName)
      }
    refresh()
  }
}
