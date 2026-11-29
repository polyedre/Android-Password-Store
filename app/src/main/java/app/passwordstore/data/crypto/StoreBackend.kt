/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.data.crypto

import java.io.File

/**
 * The encryption backend used for an entry: `pass` (OpenPGP, `.gpg` files, `.gpg-id`) or `passage`
 * (age, `.age` files, `.age-recipients`). One repository may mix both.
 */
enum class StoreBackend(val extension: String, val markerFile: String) {
  PGP("gpg", ".gpg-id"),
  AGE("age", ".age-recipients");

  companion object {
    private val extensions = entries.map(StoreBackend::extension).toSet()
    private val extensionRegex =
      entries.joinToString("|") { it.extension }.let { "\\.($it)$".toRegex() }

    /** Whether [file] is an encrypted password entry of any supported backend. */
    fun isPasswordFile(file: File): Boolean = file.isFile && file.extension in extensions

    /** Like [isPasswordFile], but for callers that also accept non-existing paths. */
    fun hasPasswordExtension(file: File): Boolean = file.extension in extensions

    /** The backend that can decrypt [file], based on its extension. */
    fun forFile(file: File): StoreBackend = if (file.extension == AGE.extension) AGE else PGP

    /** `social/example.org.age` -> `social/example.org`. */
    fun stripExtension(name: String): String = name.replace(extensionRegex, "")

    /**
     * Picks the backend new entries in [directory] should use, the way pass and passage would: the
     * nearest `.gpg-id` or `.age-recipients` file wins. Without either, a repository that already
     * holds `.age` files is treated as a passage store, as passage then encrypts to its identities.
     */
    fun forDirectory(directory: File, repositoryRoot: File): StoreBackend {
      var current: File? = directory
      val root = repositoryRoot.absoluteFile
      while (current != null) {
        if (File(current, AGE.markerFile).isFile) return AGE
        if (File(current, PGP.markerFile).isFile) return PGP
        if (current.absoluteFile == root) break
        current = current.parentFile
      }
      val hasAgeFiles =
        root
          .walkTopDown()
          .onEnter { it.name != ".git" }
          .any { it.isFile && it.extension == AGE.extension }
      return if (hasAgeFiles) AGE else PGP
    }
  }
}
