/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
plugins { id("com.github.android-password-store.kotlin-jvm-library") }

dependencies {
  api(projects.crypto.common)
  implementation(libs.androidx.annotation)
  implementation(libs.dagger.hilt.core)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.thirdparty.kotlinResult)
  implementation(libs.thirdparty.kotlinResult.coroutines)
  implementation(libs.thirdparty.bouncycastle.bcprov)
  implementation(libs.thirdparty.kage) {
    // kage ships the jdk15to18 BouncyCastle build, which clashes with the jdk18on build the rest of
    // the app (PGPainless, sshj) uses. Use the jdk18on build at the version kage expects instead.
    exclude(group = "org.bouncycastle", module = "bcprov-jdk15to18")
  }
  testImplementation(libs.bundles.testDependencies)
  testImplementation(libs.kotlinx.coroutines.test)
}
