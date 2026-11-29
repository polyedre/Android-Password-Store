/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.data.crypto

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class StoreBackendTest {

  @get:Rule val temp = TemporaryFolder()

  private fun File.touch(path: String, content: String = "") =
    File(this, path).also {
      it.parentFile?.mkdirs()
      it.writeText(content)
    }

  @Test
  fun detectsBackendFromExtension() {
    assertEquals(StoreBackend.AGE, StoreBackend.forFile(File("a/b.age")))
    assertEquals(StoreBackend.PGP, StoreBackend.forFile(File("a/b.gpg")))
    assertTrue(StoreBackend.hasPasswordExtension(File("x.age")))
    assertFalse(StoreBackend.hasPasswordExtension(File("x.txt")))
  }

  @Test
  fun stripsBothExtensions() {
    assertEquals("social/example.org", StoreBackend.stripExtension("social/example.org.age"))
    assertEquals("social/example.org", StoreBackend.stripExtension("social/example.org.gpg"))
    assertEquals("notes.age.txt", StoreBackend.stripExtension("notes.age.txt"))
  }

  @Test
  fun nearestMarkerWins() {
    val root = temp.root
    root.touch(".gpg-id", "ABCDEF")
    root.touch("work/.age-recipients", "age1xyz")
    root.touch("work/deep/x.age")
    assertEquals(StoreBackend.PGP, StoreBackend.forDirectory(root, root))
    assertEquals(StoreBackend.AGE, StoreBackend.forDirectory(File(root, "work/deep"), root))
  }

  @Test
  fun fallsBackToExistingAgeFiles() {
    val root = temp.root
    assertEquals(StoreBackend.PGP, StoreBackend.forDirectory(root, root))
    root.touch("site.age")
    assertEquals(StoreBackend.AGE, StoreBackend.forDirectory(File(root, "new"), root))
  }
}
