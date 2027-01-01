package com.focusguard.ui

import android.app.Activity
import android.text.InputType
import android.view.WindowManager
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.focusguard.R
import com.focusguard.core.Escrow
import com.focusguard.core.Graph
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.launch

/** Escrow seal dialog, shared by the setup screen (before commit) and the main menu. */
object EscrowUi {
    fun open(a: AppCompatActivity) {
        if (!Escrow.isSealed) return setupDialog(a)
        a.lifecycleScope.launch {
            val ready = Escrow.isRevealed()
            if (a.isFinishing || a.isDestroyed) return@launch
            val due = Escrow.due
            when {
                ready == true -> MaterialAlertDialogBuilder(a)
                    .setTitle(R.string.menu_escrow)
                    .setMessage(a.getString(R.string.escrow_show, Graph.settings.escrowAccount, Graph.settings.escrowPassword))
                    .setPositiveButton(android.R.string.ok, null)
                    .create().apply {
                        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        show()
                    }
                due != null -> MaterialAlertDialogBuilder(a)
                    .setTitle(R.string.menu_escrow)
                    .setMessage(if (ready == null) a.getString(R.string.escrow_time_unavailable)
                        else a.getString(R.string.escrow_requested, Escrow.fmt(due)))
                    .setNegativeButton(android.R.string.ok, null)
                    .setPositiveButton(R.string.escrow_cancel_request) { _, _ ->
                        Escrow.cancel(a)
                        Ui.toast(a, R.string.escrow_cancelled_toast)
                    }.show()
                ready == null -> Ui.toast(a, R.string.escrow_time_unavailable)
                else -> requestDialog(a)
            }
        }
    }

    private fun requestDialog(a: AppCompatActivity) {
        val phrase = EditText(a).apply { hint = a.getString(R.string.escrow_phrase) }
        MaterialAlertDialogBuilder(a)
            .setTitle(R.string.escrow_request_title)
            .setMessage(a.getString(R.string.escrow_request_text, Escrow.DELAY_HOURS))
            .setView(phrase)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.escrow_request_button) { _, _ ->
                if (phrase.text.toString().trim() != a.getString(R.string.escrow_phrase)) {
                    Ui.toast(a, R.string.escrow_phrase_wrong)
                    return@setPositiveButton
                }
                a.lifecycleScope.launch {
                    val at = Escrow.request(a)
                    if (at == null) Ui.toast(a, R.string.escrow_time_unavailable)
                    else Toast.makeText(a, a.getString(R.string.escrow_requested, Escrow.fmt(at)), Toast.LENGTH_LONG).show()
                }
            }.show()
    }

    fun setupDialog(a: AppCompatActivity, onSealed: () -> Unit = {}) {
        a.lifecycleScope.launch {
            val editable = Escrow.canEdit()
            if (a.isFinishing || a.isDestroyed) return@launch
            when (editable) {
                null -> Ui.toast(a, R.string.escrow_time_unavailable)
                false -> Ui.toast(a, R.string.locked_toast)
                true -> editDialog(a, onSealed)
            }
        }
    }

    private fun editDialog(a: Activity, onSealed: () -> Unit) {
        val pad = (16 * a.resources.displayMetrics.density).toInt()
        val account = EditText(a).apply { hint = a.getString(R.string.escrow_hint_account); setText(Graph.settings.escrowAccount) }
        fun secretField(label: Int) = EditText(a).apply {
            hint = a.getString(label)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val password = secretField(R.string.escrow_hint_password)
        val token = secretField(R.string.escrow_hint_token)
        val box = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0)
            addView(account); addView(password); addView(token)
        }
        MaterialAlertDialogBuilder(a)
            .setTitle(R.string.escrow_setup_title)
            .setMessage(a.getString(R.string.escrow_setup_text, Escrow.DELAY_HOURS))
            .setView(box)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.escrow_seal) { _, _ ->
                val ok = Escrow.setup(account.text.toString(), password.text.toString(), token.text.toString())
                Ui.toast(a, if (ok) R.string.escrow_sealed_toast else R.string.escrow_setup_refused)
                if (ok) onSealed()
            }
            .create().apply {
                window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                show()
            }
    }
}
