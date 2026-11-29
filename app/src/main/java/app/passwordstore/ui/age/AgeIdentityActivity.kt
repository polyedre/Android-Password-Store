/*
 * Copyright © 2014-2024 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.age

import android.content.ClipData
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import app.passwordstore.R
import app.passwordstore.crypto.AgeKeyUtils
import app.passwordstore.crypto.AgeRecipient
import app.passwordstore.ui.APSAppBar
import app.passwordstore.ui.compose.theme.APSTheme
import app.passwordstore.ui.compose.theme.SpacingLarge
import app.passwordstore.ui.compose.theme.SpacingMedium
import app.passwordstore.util.auth.AgeIdentityKeystore
import app.passwordstore.util.auth.BiometricUnlockException
import app.passwordstore.util.extensions.clipboard
import app.passwordstore.util.viewmodel.AgeIdentityEvent
import app.passwordstore.util.viewmodel.AgeIdentityItem
import app.passwordstore.util.viewmodel.AgeIdentityViewModel
import dagger.hilt.android.AndroidEntryPoint
import java.security.GeneralSecurityException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Manages the age identities used to decrypt passage entries.
 *
 * The recommended setup is to generate an identity on this device and add its public recipient to
 * the store's `.age-recipients` file on a computer, then re-encrypt the store there (`passage
 * reencrypt`). The secret key never has to leave the phone. Importing an existing identity file
 * (e.g. `~/.passage/identities`) is supported too.
 */
@AndroidEntryPoint
class AgeIdentityActivity : FragmentActivity() {

  private val viewModel: AgeIdentityViewModel by viewModels()

  private val importAction =
    registerForActivityResult(OpenDocument()) { uri ->
      if (uri == null) return@registerForActivityResult
      val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
      if (bytes != null) viewModel.import(bytes)
    }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    // Passphrases and identities are shown here; keep them out of screenshots and recents.
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    setContent {
      APSTheme {
        var showMenu by remember { mutableStateOf(false) }
        var showGenerate by remember { mutableStateOf(false) }
        Scaffold(
          topBar = {
            APSAppBar(
              title = stringResource(R.string.activity_label_age_identities),
              navigationIcon = painterResource(R.drawable.ic_arrow_back_black_24dp),
              onNavigationIconClick = { finish() },
              backgroundColor = MaterialTheme.colorScheme.surface,
            )
          },
          floatingActionButton = {
            FloatingActionButton(onClick = { showMenu = true }) {
              Icon(
                painter = painterResource(R.drawable.ic_add_48dp),
                contentDescription = stringResource(R.string.age_identity_add),
              )
              DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                DropdownMenuItem(
                  text = { Text(stringResource(R.string.age_identity_generate)) },
                  onClick = {
                    showMenu = false
                    showGenerate = true
                  },
                )
                DropdownMenuItem(
                  text = { Text(stringResource(R.string.age_identity_import)) },
                  onClick = {
                    showMenu = false
                    importAction.launch(arrayOf("*/*"))
                  },
                )
              }
            }
          },
        ) { paddingValues ->
          IdentityList(
            identities = viewModel.identities,
            onCopy = ::copyRecipient,
            onShare = ::shareRecipient,
            onDelete = viewModel::delete,
            modifier = Modifier.padding(paddingValues),
          )
        }
        if (showGenerate) {
          GenerateDialog(
            fingerprintAvailable = AgeIdentityKeystore.isAvailable(this),
            onDismiss = { showGenerate = false },
            onGenerate = { useFingerprint, passphrase ->
              showGenerate = false
              if (useFingerprint) generateFingerprintProtected() else viewModel.generate(passphrase)
            },
          )
        }
        EventDialog(viewModel.event)
        LaunchedEffect(viewModel.addedIdentity) {
          if (viewModel.addedIdentity) setResult(RESULT_OK)
        }
      }
    }
  }

  @Composable
  private fun EventDialog(event: AgeIdentityEvent?) {
    when (event) {
      null -> {}
      is AgeIdentityEvent.Added -> {
        AlertDialog(
          onDismissRequest = viewModel::consumeEvent,
          title = { Text(stringResource(R.string.age_identity_added_title)) },
          text = {
            Column(verticalArrangement = Arrangement.spacedBy(SpacingMedium)) {
              Text(stringResource(R.string.age_identity_added_message))
              SelectionContainer { Text(event.recipient.value, fontFamily = FontFamily.Monospace) }
            }
          },
          confirmButton = {
            TextButton(onClick = { shareRecipient(event.recipient) }) {
              Text(stringResource(R.string.age_identity_share))
            }
          },
          dismissButton = {
            TextButton(onClick = viewModel::consumeEvent) {
              Text(stringResource(android.R.string.ok))
            }
          },
        )
      }
      is AgeIdentityEvent.NeedsPassphrase ->
        PassphraseDialog(
          title = stringResource(R.string.age_identity_passphrase_title),
          message =
            stringResource(
              if (event.isRetry) R.string.age_identity_passphrase_wrong
              else R.string.age_identity_passphrase_message
            ),
          confirmPassphrase = false,
          onDismiss = viewModel::consumeEvent,
          onConfirm = { passphrase ->
            viewModel.consumeEvent()
            viewModel.importWithPassphrase(event.key, passphrase)
          },
        )
      is AgeIdentityEvent.AlreadyExists ->
        AlertDialog(
          onDismissRequest = viewModel::consumeEvent,
          title = { Text(stringResource(R.string.age_identity_exists_title)) },
          text = { Text(stringResource(R.string.age_identity_exists_message)) },
          confirmButton = {
            TextButton(
              onClick = {
                viewModel.consumeEvent()
                viewModel.importWithPassphrase(event.key, event.passphrase, replace = true)
              }
            ) {
              Text(stringResource(R.string.dialog_yes))
            }
          },
          dismissButton = {
            TextButton(onClick = viewModel::consumeEvent) {
              Text(stringResource(R.string.dialog_no))
            }
          },
        )
      is AgeIdentityEvent.InvalidIdentity ->
        MessageDialog(stringResource(R.string.age_identity_invalid), viewModel::consumeEvent)
      is AgeIdentityEvent.Failed -> MessageDialog(event.message, viewModel::consumeEvent)
    }
  }

  /**
   * Generates an identity and wraps it with the fingerprint-bound Keystore key. The plaintext
   * identity only exists in memory until it is wrapped.
   */
  private fun generateFingerprintProtected() {
    lifecycleScope.launch {
      try {
        val (identity, recipient) =
          withContext(Dispatchers.Default) { AgeKeyUtils.generate(passphrase = null) }
        val cipher =
          AgeIdentityKeystore.authorize(
            this@AgeIdentityActivity,
            AgeIdentityKeystore.encryptCipher(),
            R.string.age_identity_biometric_protect,
          )
        val wrapped = AgeIdentityKeystore.wrap(cipher, identity)
        identity.contents.fill(0)
        viewModel.addFingerprintProtected(wrapped, recipient)
      } catch (e: BiometricUnlockException) {
        if (!e.isCanceled) viewModel.reportFailure(e.message.orEmpty())
      } catch (e: GeneralSecurityException) {
        viewModel.reportFailure(e.message ?: e.javaClass.simpleName)
      }
    }
  }

  private fun copyRecipient(recipient: AgeRecipient) {
    clipboard?.setPrimaryClip(ClipData.newPlainText("age recipient", recipient.value))
  }

  private fun shareRecipient(recipient: AgeRecipient) {
    val intent =
      Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, recipient.value)
      }
    startActivity(Intent.createChooser(intent, getString(R.string.age_identity_share)))
  }
}

@Composable
private fun IdentityList(
  identities: List<AgeIdentityItem>,
  onCopy: (AgeRecipient) -> Unit,
  onShare: (AgeRecipient) -> Unit,
  onDelete: (AgeRecipient) -> Unit,
  modifier: Modifier = Modifier,
) {
  if (identities.isEmpty()) {
    Column(
      modifier = modifier.fillMaxSize().padding(SpacingLarge),
      verticalArrangement = Arrangement.Center,
      horizontalAlignment = Alignment.CenterHorizontally,
    ) {
      Text(stringResource(R.string.age_identity_empty_guidance))
    }
    return
  }
  LazyColumn(modifier = modifier) {
    items(identities, key = { it.recipient.value }) { item ->
      IdentityCard(item, onCopy, onShare, onDelete)
    }
  }
}

@Composable
private fun IdentityCard(
  item: AgeIdentityItem,
  onCopy: (AgeRecipient) -> Unit,
  onShare: (AgeRecipient) -> Unit,
  onDelete: (AgeRecipient) -> Unit,
) {
  var isDeleting by remember { mutableStateOf(false) }
  Card(modifier = Modifier.fillMaxWidth().padding(SpacingMedium)) {
    Column(modifier = Modifier.padding(SpacingLarge)) {
      SelectionContainer { Text(item.recipient.value, fontFamily = FontFamily.Monospace) }
      Text(
        stringResource(
          when {
            item.isFingerprintProtected -> R.string.age_identity_fingerprint_protected
            item.isPassphraseProtected -> R.string.age_identity_protected
            else -> R.string.age_identity_unprotected
          }
        ),
        style = MaterialTheme.typography.bodySmall,
      )
      Row(horizontalArrangement = Arrangement.spacedBy(SpacingMedium)) {
        TextButton(onClick = { onCopy(item.recipient) }) {
          Text(stringResource(R.string.age_identity_copy))
        }
        TextButton(onClick = { onShare(item.recipient) }) {
          Text(stringResource(R.string.age_identity_share))
        }
        IconButton(onClick = { isDeleting = true }) {
          Icon(
            painter = painterResource(R.drawable.ic_delete_24dp),
            contentDescription = stringResource(R.string.delete),
          )
        }
      }
    }
  }
  if (isDeleting) {
    AlertDialog(
      onDismissRequest = { isDeleting = false },
      title = { Text(stringResource(R.string.age_identity_delete_title)) },
      text = { Text(stringResource(R.string.age_identity_delete_message)) },
      confirmButton = {
        TextButton(
          onClick = {
            isDeleting = false
            onDelete(item.recipient)
          }
        ) {
          Text(stringResource(R.string.dialog_yes))
        }
      },
      dismissButton = {
        TextButton(onClick = { isDeleting = false }) { Text(stringResource(R.string.dialog_no)) }
      },
    )
  }
}

@Composable
private fun PassphraseDialog(
  title: String,
  message: String,
  confirmPassphrase: Boolean,
  onDismiss: () -> Unit,
  onConfirm: (String) -> Unit,
) {
  var passphrase by remember { mutableStateOf("") }
  var confirmation by remember { mutableStateOf("") }
  val mismatch = confirmPassphrase && passphrase != confirmation
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(title) },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(SpacingMedium)) {
        Text(message)
        OutlinedTextField(
          value = passphrase,
          onValueChange = { passphrase = it },
          label = { Text(stringResource(R.string.age_identity_passphrase_hint)) },
          visualTransformation = PasswordVisualTransformation(),
          singleLine = true,
        )
        if (confirmPassphrase) {
          OutlinedTextField(
            value = confirmation,
            onValueChange = { confirmation = it },
            label = { Text(stringResource(R.string.age_identity_passphrase_confirm_hint)) },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            isError = mismatch,
          )
        }
      }
    },
    confirmButton = {
      TextButton(onClick = { onConfirm(passphrase) }, enabled = !mismatch) {
        Text(stringResource(android.R.string.ok))
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
    },
  )
}

@Composable
private fun MessageDialog(message: String, onDismiss: () -> Unit) {
  AlertDialog(
    onDismissRequest = onDismiss,
    text = { Text(message) },
    confirmButton = {
      TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.ok)) }
    },
  )
}

@Composable
private fun GenerateDialog(
  fingerprintAvailable: Boolean,
  onDismiss: () -> Unit,
  onGenerate: (useFingerprint: Boolean, passphrase: String) -> Unit,
) {
  var useFingerprint by remember { mutableStateOf(fingerprintAvailable) }
  var passphrase by remember { mutableStateOf("") }
  var confirmation by remember { mutableStateOf("") }
  val mismatch = !useFingerprint && passphrase != confirmation
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(stringResource(R.string.age_identity_generate)) },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(SpacingMedium)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
          Text(
            stringResource(R.string.age_identity_use_fingerprint),
            modifier = Modifier.weight(1f),
          )
          Switch(
            checked = useFingerprint,
            onCheckedChange = { useFingerprint = it },
            enabled = fingerprintAvailable,
          )
        }
        Text(
          stringResource(
            when {
              useFingerprint -> R.string.age_identity_fingerprint_message
              fingerprintAvailable -> R.string.age_identity_generate_message
              else -> R.string.age_identity_fingerprint_unavailable
            }
          ),
          style = MaterialTheme.typography.bodySmall,
        )
        if (!useFingerprint) {
          OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = { Text(stringResource(R.string.age_identity_passphrase_hint)) },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
          )
          OutlinedTextField(
            value = confirmation,
            onValueChange = { confirmation = it },
            label = { Text(stringResource(R.string.age_identity_passphrase_confirm_hint)) },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            isError = mismatch,
          )
        }
      }
    },
    confirmButton = {
      TextButton(onClick = { onGenerate(useFingerprint, passphrase) }, enabled = !mismatch) {
        Text(stringResource(R.string.ssh_keygen_generate))
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
    },
  )
}
