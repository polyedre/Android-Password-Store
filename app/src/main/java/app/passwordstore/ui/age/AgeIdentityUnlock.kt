/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.age

import androidx.fragment.app.FragmentActivity
import app.passwordstore.R
import app.passwordstore.crypto.AgeKey
import app.passwordstore.data.crypto.CryptoRepository
import app.passwordstore.util.auth.AgeIdentityKeystore
import app.passwordstore.util.auth.BiometricUnlockException
import app.passwordstore.util.auth.WrappedIdentityInvalidatedException
import java.security.GeneralSecurityException
import logcat.LogPriority.ERROR
import logcat.asLog
import logcat.logcat

sealed interface AgeUnlockResult {
  /** [identities] is empty when no identity needs a fingerprint. */
  data class Unlocked(val identities: List<AgeKey>) : AgeUnlockResult

  data object Canceled : AgeUnlockResult

  data class Failed(val message: String) : AgeUnlockResult
}

/** Asks for the fingerprint if any stored age identity is protected by one, and unwraps it. */
suspend fun FragmentActivity.unlockFingerprintAgeIdentities(
  repository: CryptoRepository
): AgeUnlockResult {
  val wrapped = repository.getWrappedAgeIdentities()
  if (wrapped.isEmpty()) return AgeUnlockResult.Unlocked(emptyList())
  return try {
    AgeUnlockResult.Unlocked(AgeIdentityKeystore.unwrapAll(this, wrapped))
  } catch (e: BiometricUnlockException) {
    if (e.isCanceled) AgeUnlockResult.Canceled else AgeUnlockResult.Failed(e.message.orEmpty())
  } catch (e: WrappedIdentityInvalidatedException) {
    logcat(ERROR) { e.asLog() }
    AgeUnlockResult.Failed(getString(R.string.age_identity_biometric_invalidated))
  } catch (e: GeneralSecurityException) {
    logcat(ERROR) { e.asLog() }
    AgeUnlockResult.Failed(e.message ?: e.javaClass.simpleName)
  }
}
