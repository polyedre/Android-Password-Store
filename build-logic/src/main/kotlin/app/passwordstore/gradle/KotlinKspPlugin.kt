/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.gradle

import com.google.devtools.ksp.gradle.KspExtension
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure

@Suppress("Unused")
class KotlinKspPlugin : Plugin<Project> {

  override fun apply(project: Project) {
    project.pluginManager.apply("com.google.devtools.ksp")
    project.extensions.configure<KspExtension> {
      // https://dagger.dev/dev-guide/compiler-options#fastinit-mode
      arg("dagger.fastInit", "enabled")
      // Enable the better, experimental error messages
      // https://github.com/google/dagger/commit/0d2505a727b54f47b8677f42dd4fc5c1924e37f5
      arg("dagger.experimentalDaggerErrorMessages", "enabled")
      // Share test components for when we start leveraging Hilt for tests
      // https://github.com/google/dagger/releases/tag/dagger-2.34
      arg("dagger.hilt.shareTestComponents", "true")
      // Enables per-module validation for faster error detection
      // https://github.com/google/dagger/commit/325b516ac6a53d3fc973d247b5231fafda9870a2
      arg("dagger.moduleBindingValidation", "ERROR")
    }
    project.tasks
      .matching { it.name.startsWith("ksp") && it.name.endsWith("UnitTestKotlin") }
      .configureEach { enabled = false }
  }
}
