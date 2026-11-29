# Password Store (passage)

An unofficial fork of [Android Password Store](https://github.com/android-password-store/Android-Password-Store)
that adds support for [passage](https://github.com/FiloSottile/passage), the
[age](https://age-encryption.org)-based fork of `pass`.

> [!NOTE]
>
> This is a modified fork (changes made in November 2026). It is not affiliated with or supported
> by the upstream project, which is
> [no longer actively developed](https://github.com/android-password-store/Android-Password-Store/discussions/3260).
> It is distributed under the same GPL-3.0-only license.

## What this fork adds

- **passage stores**: reads and writes age-encrypted `.age` entries, encrypting to the recipients
  listed in the nearest `.age-recipients` file, like `passage` does. Regular `pass` stores (`.gpg`,
  `.gpg-id`) keep working, and one repository may mix both.
- **On-device age identity**: generate an age identity on the phone (Settings → "age identities (passage)")
  and add its `age1…` recipient to `.age-recipients` on a computer, then re-encrypt the store
  there (`passage reencrypt`). No OpenKeychain needed.
- **Fingerprint protection**: instead of a passphrase, the identity can be encrypted with a key
  kept in the Android Keystore (StrongBox when available) that unlocks only after a strong
  biometric check. Enrolling a new fingerprint invalidates it, and the identity must be generated
  again.
- **YubiKey recipients**: entries can be saved for `age1yubikey1…` recipients created with
  [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey), for example a hardware backup
  key. Decrypting with a YubiKey on the phone is not supported.
- **Side-by-side install**: the app id is `app.passwordstore.passage` and the label is
  "Password Store (passage)", so it installs next to the official app.

## Setting up a passage store

1. On a computer, create the store with passage and push it to a git remote.
2. In the app, clone the repository (an SSH key generated in the app works well as a read-write
   deploy key).
3. Generate an age identity in the app, optionally fingerprint-protected, and share its recipient.
4. On the computer, append the recipient to `.age-recipients`, run `passage reencrypt`, commit and
   push, then sync the app.

Sync the app before saving an entry: an entry saved from an outdated copy of the store is
encrypted to the old recipient list.

## Building

There are no prebuilt releases. Build a debug APK with:

```sh
./gradlew :app:assembleFreeDebug
```

The APK lands in `app/build/outputs/apk/free/debug/`. Keep the same debug keystore
(`~/.android/debug.keystore`) between builds, or Android will refuse to update the installed app.

## Upstream

Documentation for everything else lives at [docs.passwordstore.app](https://docs.passwordstore.app).
Please do not report issues with this fork upstream.

<sub>Google Play and the Google Play logo are trademarks of Google LLC.</sub>
