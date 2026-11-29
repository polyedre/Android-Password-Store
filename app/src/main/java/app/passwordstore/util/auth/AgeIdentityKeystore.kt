/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.util.auth

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.StringRes
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.passwordstore.R
import app.passwordstore.crypto.AgeKey
import app.passwordstore.crypto.AgeKeyUtils
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/** Thrown when the user cancels or fails the fingerprint prompt. */
class BiometricUnlockException(val code: Int, message: CharSequence) :
  Exception(message.toString()) {
  val isCanceled: Boolean
    get() =
      code == BiometricPrompt.ERROR_USER_CANCELED ||
        code == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
        code == BiometricPrompt.ERROR_CANCELED
}

/** Thrown when fingerprints changed since an identity was wrapped, so it cannot be unwrapped. */
class WrappedIdentityInvalidatedException(cause: Throwable) :
  Exception("The key protecting this identity was invalidated", cause)

/**
 * Protects age identities with a fingerprint instead of a passphrase.
 *
 * Identities are encrypted with an AES-256-GCM key that lives in the Android Keystore (in StrongBox
 * when available), never leaves it, and can only be used for one operation right after a strong
 * biometric authentication. Enrolling a new fingerprint permanently invalidates the key, after
 * which wrapped identities must be generated again.
 *
 * Wrapped format: [AgeKeyUtils.WRAPPED_MAGIC], one byte of IV length, the IV, the ciphertext.
 */
object AgeIdentityKeystore {

  private const val KEYSTORE = "AndroidKeyStore"
  private const val ALIAS = "age_identity_wrapping_key"
  private const val TRANSFORMATION = "AES/GCM/NoPadding"
  private const val TAG_BITS = 128

  /** Whether a strong biometric (e.g. a fingerprint) is enrolled and usable. */
  fun isAvailable(context: Context): Boolean =
    BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) ==
      BiometricManager.BIOMETRIC_SUCCESS

  /** A cipher ready to wrap a new identity once authorized by [authorize]. */
  fun encryptCipher(): Cipher {
    val cipher = Cipher.getInstance(TRANSFORMATION)
    try {
      cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    } catch (e: KeyPermanentlyInvalidatedException) {
      // Fingerprints changed: identities wrapped with the old key are already lost, so start over.
      deleteKey()
      cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    }
    return cipher
  }

  /** A cipher ready to unwrap [wrapped] once authorized by [authorize]. */
  fun decryptCipher(wrapped: AgeKey): Cipher {
    val (iv, _) = split(wrapped)
    val key =
      loadKey() ?: throw WrappedIdentityInvalidatedException(IllegalStateException("No key"))
    return try {
      Cipher.getInstance(TRANSFORMATION).apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
      }
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw WrappedIdentityInvalidatedException(e)
    }
  }

  fun wrap(authorizedCipher: Cipher, identity: AgeKey): AgeKey {
    val ciphertext = authorizedCipher.doFinal(identity.contents)
    val iv = authorizedCipher.iv
    val out = ByteArrayOutputStream()
    out.write(AgeKeyUtils.WRAPPED_MAGIC.encodeToByteArray())
    out.write(iv.size)
    out.write(iv)
    out.write(ciphertext)
    return AgeKey(out.toByteArray())
  }

  fun unwrap(authorizedCipher: Cipher, wrapped: AgeKey): AgeKey =
    AgeKey(authorizedCipher.doFinal(split(wrapped).second))

  /**
   * Shows the fingerprint prompt bound to [cipher], returning the cipher once it may be used.
   * Throws [BiometricUnlockException] if the user cancels or authentication fails for good.
   */
  suspend fun authorize(
    activity: FragmentActivity,
    cipher: Cipher,
    @StringRes title: Int,
    @StringRes subtitle: Int? = null,
  ): Cipher = suspendCancellableCoroutine { continuation ->
    val callback =
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          if (!continuation.isActive) return
          val authorized = result.cryptoObject?.cipher
          if (authorized != null) continuation.resume(authorized)
          else
            continuation.resumeWithException(
              BiometricUnlockException(BiometricPrompt.ERROR_VENDOR, "No cipher returned")
            )
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          if (continuation.isActive) {
            continuation.resumeWithException(BiometricUnlockException(errorCode, errString))
          }
        }

        // A single failed attempt keeps the prompt open for another try.
        override fun onAuthenticationFailed() {}
      }
    val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
    val info =
      BiometricPrompt.PromptInfo.Builder()
        .setTitle(activity.getString(title))
        .apply { if (subtitle != null) setSubtitle(activity.getString(subtitle)) }
        .setAllowedAuthenticators(BIOMETRIC_STRONG)
        .setNegativeButtonText(activity.getString(android.R.string.cancel))
        .build()
    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    continuation.invokeOnCancellation { prompt.cancelAuthentication() }
  }

  /**
   * Unwraps every identity in [wrapped], asking for the fingerprint once per identity. Most setups
   * have a single wrapped identity.
   */
  suspend fun unwrapAll(activity: FragmentActivity, wrapped: List<AgeKey>): List<AgeKey> =
    wrapped.map { key ->
      val cipher = authorize(activity, decryptCipher(key), R.string.age_identity_biometric_unlock)
      unwrap(cipher, key)
    }

  private fun split(wrapped: AgeKey): Pair<ByteArray, ByteArray> {
    val bytes = wrapped.contents
    val offset = AgeKeyUtils.WRAPPED_MAGIC.encodeToByteArray().size
    require(AgeKeyUtils.isWrapped(wrapped) && bytes.size > offset + 1) { "Not a wrapped identity" }
    val ivLength = bytes[offset].toInt() and 0xff
    val ivStart = offset + 1
    require(bytes.size > ivStart + ivLength) { "Truncated wrapped identity" }
    return bytes.copyOfRange(ivStart, ivStart + ivLength) to
      bytes.copyOfRange(ivStart + ivLength, bytes.size)
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

  private fun loadKey(): SecretKey? = keyStore().getKey(ALIAS, null) as SecretKey?

  private fun deleteKey() = keyStore().deleteEntry(ALIAS)

  private fun getOrCreateKey(): SecretKey = loadKey() ?: generateKey(strongBox = true)

  private fun generateKey(strongBox: Boolean): SecretKey {
    val spec =
      KeyGenParameterSpec.Builder(
          ALIAS,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(true)
        .apply {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Every single use needs a fresh strong biometric authentication.
            setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
          } else {
            @Suppress("DEPRECATION") setUserAuthenticationValidityDurationSeconds(-1)
          }
          if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            setIsStrongBoxBacked(true)
          }
        }
        .build()
    return try {
      KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        .apply { init(spec) }
        .generateKey()
    } catch (e: ProviderException) {
      // StrongBoxUnavailableException (API 28+) is a ProviderException; retry without StrongBox.
      if (!strongBox) throw e
      generateKey(strongBox = false)
    }
  }
}
