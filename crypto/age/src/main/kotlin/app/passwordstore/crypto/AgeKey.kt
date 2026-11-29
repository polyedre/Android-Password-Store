/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

/**
 * The contents of an age identity file, as written by `age-keygen` and read by passage from
 * `~/.passage/identities`. The contents may either be plaintext (`AGE-SECRET-KEY-1...` lines) or be
 * an age file encrypted with a passphrase (binary or ASCII armored), which is how passage expects
 * passphrase-protected identities to be stored.
 */
@JvmInline public value class AgeKey(public val contents: ByteArray)

/**
 * An age recipient, i.e. a public key that files can be encrypted to. This is a single line of a
 * passage `.age-recipients` file such as `age1...`, `age1pq1...`, `ssh-ed25519 ...` or `ssh-rsa
 * ...`.
 */
@JvmInline
public value class AgeRecipient(public val value: String) {
  override fun toString(): String = value
}
