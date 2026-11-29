/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.injection.crypto

import android.content.Context
import app.passwordstore.crypto.AgeKeyManager
import app.passwordstore.crypto.PGPKeyManager
import app.passwordstore.util.coroutines.DispatcherProvider
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Qualifier

@Module
@InstallIn(SingletonComponent::class)
object KeyManagerModule {
  @Provides
  fun providePGPKeyManager(
    @PGPKeyDir keyDir: String,
    dispatcherProvider: DispatcherProvider,
  ): PGPKeyManager {
    return PGPKeyManager(keyDir, dispatcherProvider.io())
  }

  /** age identities live directly under filesDir, in [AgeKeyManager]'s own subdirectory. */
  @Provides
  fun provideAgeKeyManager(
    @ApplicationContext context: Context,
    dispatcherProvider: DispatcherProvider,
  ): AgeKeyManager {
    return AgeKeyManager(context.filesDir.absolutePath, dispatcherProvider.io())
  }

  @Provides
  @PGPKeyDir
  fun providePGPKeyDir(@ApplicationContext context: Context): String {
    return context.filesDir.resolve("pgp_keys").absolutePath
  }
}

@Qualifier @Retention(AnnotationRetention.RUNTIME) annotation class PGPKeyDir
