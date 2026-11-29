/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

/** [CryptoOptions] implementation for age encrypt operations. */
public class AgeEncryptOptions private constructor(private val values: Map<String, Boolean>) :
  CryptoOptions {

  internal companion object {
    const val ASCII_ARMOR = "ASCII_ARMOR"
  }

  override fun isOptionEnabled(option: String): Boolean = values.getOrDefault(option, false)

  /** Implementation of a builder pattern for [AgeEncryptOptions]. */
  public class Builder {
    private val optionsMap = mutableMapOf<String, Boolean>()

    /** Toggle whether the output is ASCII armored. passage itself writes binary files. */
    public fun withAsciiArmor(enabled: Boolean): Builder {
      optionsMap[ASCII_ARMOR] = enabled
      return this
    }

    /** Build the final [AgeEncryptOptions] object. */
    public fun build(): AgeEncryptOptions = AgeEncryptOptions(optionsMap)
  }
}

/** [CryptoOptions] implementation for age decrypt operations. There are none yet. */
public class AgeDecryptOptions : CryptoOptions {
  override fun isOptionEnabled(option: String): Boolean = false
}
