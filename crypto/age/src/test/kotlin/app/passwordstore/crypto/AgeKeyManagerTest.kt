/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import app.passwordstore.crypto.errors.IncorrectPassphraseException
import app.passwordstore.crypto.errors.InvalidKeyException
import app.passwordstore.crypto.errors.KeyAlreadyExistsException
import com.github.michaelbull.result.getError
import com.github.michaelbull.result.unwrap
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class AgeKeyManagerTest {

  @get:Rule val temporaryFolder: TemporaryFolder = TemporaryFolder()
  private val dispatcher = StandardTestDispatcher()
  private val keyManager by lazy { AgeKeyManager(temporaryFolder.root.absolutePath, dispatcher) }
  private val identity = AgeKey(resource("identity"))
  private val protectedIdentity = AgeKey(resource("identity_protected"))
  private val recipient =
    AgeRecipient(
      resource("identity")
        .decodeToString()
        .lines()
        .first { it.startsWith("# public key: ") }
        .removePrefix("# public key: ")
    )

  @Test
  fun addAndLookUpPlainIdentity() =
    runTest(dispatcher) {
      keyManager.addKey(identity).unwrap()
      assertEquals(recipient, keyManager.getKeyId(identity))
      assertContentEquals(identity.contents, keyManager.getKeyById(recipient).unwrap().contents)
      assertEquals(listOf(recipient), keyManager.getAllRecipients().unwrap())
    }

  @Test
  fun protectedIdentityNeedsCorrectPassphrase() =
    runTest(dispatcher) {
      val error = keyManager.addKey(protectedIdentity, "wrong").getError()
      assertIs<IncorrectPassphraseException>(error)
      keyManager.addKey(protectedIdentity, "correct horse").unwrap()
      // The recipient is known later without the passphrase, thanks to the sidecar.
      assertEquals(recipient, keyManager.getKeyId(protectedIdentity))
      assertEquals(listOf(recipient), keyManager.getAllRecipients().unwrap())
    }

  @Test
  fun wrappedIdentityIsStoredWithGivenRecipients() =
    runTest(dispatcher) {
      val wrapped = AgeKey((AgeKeyUtils.WRAPPED_MAGIC + "opaque-ciphertext").encodeToByteArray())
      assertTrue(AgeKeyUtils.isWrapped(wrapped))
      assertFalse(AgeKeyUtils.isWrapped(identity))
      assertIs<InvalidKeyException>(
        keyManager.addWrappedKey(identity, listOf(recipient)).getError()
      )
      keyManager.addWrappedKey(wrapped, listOf(recipient)).unwrap()
      assertEquals(recipient, keyManager.getKeyId(wrapped))
      assertEquals(listOf(recipient), keyManager.getAllRecipients().unwrap())
      assertContentEquals(wrapped.contents, keyManager.getKeyById(recipient).unwrap().contents)
    }

  @Test
  fun duplicateRequiresReplace() =
    runTest(dispatcher) {
      keyManager.addKey(identity).unwrap()
      assertIs<KeyAlreadyExistsException>(keyManager.addKey(identity).getError())
      keyManager.addKey(protectedIdentity, "correct horse", replace = true).unwrap()
      assertEquals(1, keyManager.getAllKeys().unwrap().size)
    }

  @Test
  fun removeKey() =
    runTest(dispatcher) {
      keyManager.addKey(identity).unwrap()
      keyManager.removeKey(recipient).unwrap()
      assertTrue(keyManager.getAllKeys().unwrap().isEmpty())
    }
}
