package com.focusguard.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import androidx.room.withTransaction
import com.focusguard.R
import com.focusguard.core.Directives
import com.focusguard.core.Graph
import com.focusguard.data.AppRule
import com.focusguard.data.BlockMode
import com.focusguard.data.DomainRule
import com.focusguard.databinding.ActivityListBinding
import com.focusguard.databinding.ItemTwoLinesBinding
import com.focusguard.net.DnsFilterVpnService
import com.focusguard.net.DomainFilter
import com.focusguard.policy.PolicyController
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * Shows every launchable app with its effective mode, plus user-added blocked domains.
 * During a commitment, app access goes through the same window as web requests.
 */
class BlockingActivity : AppCompatActivity() {

    private lateinit var b: ActivityListBinding
    private val adapter = Adapter(::onRowClick)

    private sealed class Row {
        data class Status(val text: String) : Row()
        data class Header(val title: String) : Row()
        data class Pending(val pkg: String, val label: String, val deadline: Long) : Row()
        data class App(val app: PolicyController.InstalledApp, val mode: BlockMode, val requestable: Boolean) : Row()
        data class Domain(val rule: DomainRule) : Row()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityListBinding.inflate(layoutInflater)
        setContentView(b.root)
        b.toolbar.title = getString(R.string.blocking_title)
        b.toolbar.setNavigationOnClickListener { finish() }
        b.header.visibility = View.GONE
        b.list.layoutManager = LinearLayoutManager(this)
        b.list.adapter = adapter
        b.fab.setOnClickListener { addDomainDialog() }
    }

    override fun onResume() {
        super.onResume()
        reload()
    }

    private fun locked(): Boolean = Graph.settings.isCommitmentActive(Instant.now())

    private fun reload() {
        lifecycleScope.launch {
            val active = locked()
            val rows = withContext(Dispatchers.IO) {
                val rules = Graph.db.appRules().all().associate { it.packageName to it.mode }
                val start = Graph.settings.commitmentStartMillis()
                val book = Graph.settings.rules
                val apps = Graph.policy.launchableApps(Graph.settings.managedPackages + book.pendingApps.keys)
                    .filter { it.packageName != packageName }
                    .map { app ->
                        val rule = rules[app.packageName]
                        val mode = Graph.policy.decide(app, rule, start, book.grantedApps)
                        Row.App(app, mode, active && mode != BlockMode.ALLOW &&
                            app.packageName !in book.pendingApps && Graph.policy.canRequest(app, rule))
                    }
                    .sortedWith(compareBy<Row.App> { it.mode.ordinal }.thenBy { it.app.label.lowercase() })
                val domains = Graph.db.domainRules().all().filter { it.blocked }.sortedBy { it.host }.map { Row.Domain(it) }
                buildList<Row> {
                    if (book.pendingApps.isNotEmpty()) {
                        add(Row.Header(getString(R.string.app_waiting, book.pendingApps.size, Directives.MAX_PENDING)))
                        for ((pkg, time) in book.pendingApps.entries.sortedBy { it.value }) {
                            val label = apps.find { it.app.packageName == pkg }?.app?.label ?: pkg
                            add(Row.Pending(pkg, label, time))
                        }
                    }
                    val (eligible, other) = apps.partition { it.requestable }
                    if (eligible.isNotEmpty()) {
                        add(Row.Header(getString(R.string.app_eligible)))
                        addAll(eligible)
                    }
                    add(Row.Header(getString(R.string.blocking_apps)))
                    addAll(other)
                    add(Row.Header(getString(R.string.blocking_domains)))
                    addAll(domains)
                }
            }
            val stats = Graph.stats
            val recent = stats.recentBlocked().takeLast(5).ifEmpty { listOf(getString(R.string.blocking_none)) }
            val status = listOf(
                getString(
                    R.string.blocking_status,
                    yesNo(Graph.policy.isDeviceOwner),
                    yesNo(DnsFilterVpnService.isTunnelUp),
                    Graph.filterStore.downloadedCount(),
                ),
                getString(R.string.blocking_stats, stats.dnsQueries.get(), stats.dnsBlocked.get()),
                getString(R.string.blocking_recent, recent.joinToString(", ")),
                allowOnlyLine(),
                frpLine(),
                com.focusguard.core.Escrow.statusLine(this@BlockingActivity),
            ).filter { it.isNotEmpty() }.joinToString("\n")
            val hint = if (active) getString(R.string.blocking_locked_hint, Graph.settings.window().toString()) else ""
            adapter.submit(listOf(Row.Status(listOf(hint, status).filter { it.isNotEmpty() }.joinToString("\n\n"))) + rows)
        }
    }

    private fun yesNo(v: Boolean) = getString(if (v) R.string.yes else R.string.no)

    private fun frpLine(): String {
        val id = Graph.settings.frpAccountId ?: return getString(
            if (Graph.policy.frpSupported()) R.string.blocking_frp_off else R.string.blocking_frp_unsupported
        )
        return getString(R.string.blocking_frp_on, id.takeLast(4), yesNo(id in Graph.policy.frpAccounts()))
    }

    private fun allowOnlyLine(): String {
        val s = Graph.settings
        if (!s.allowOnly()) return getString(R.string.blocking_blocklist_mode)
        val r = s.rules
        val pending = r.pending.entries.sortedBy { it.value }
            .joinToString(", ") { "${it.key} @ ${Ui.dateTime(it.value)}" }
            .ifEmpty { getString(R.string.blocking_none) }
        return getString(
            R.string.blocking_allow_only,
            Graph.filterStore.baseAllowlistCount(), r.granted.size, r.unallowed.size, s.window().toString(), pending,
        )
    }

    private fun onRowClick(row: Row) {
        when (row) {
            is Row.App -> if (row.requestable) requestApp(row) else cycleApp(row)
            is Row.Pending -> MaterialAlertDialogBuilder(this)
                .setTitle(getString(R.string.app_cancel_title, row.label))
                .setMessage(getString(R.string.app_pending_time, Ui.dateTime(row.deadline), row.pkg))
                .setNegativeButton(R.string.app_keep, null)
                .setPositiveButton(R.string.app_cancel) { _, _ ->
                    applyChange { Graph.directives.cancelApp(row.pkg) }
                }.show()
            is Row.Domain -> removeDomain(row.rule)
            is Row.Header, is Row.Status -> Unit
        }
    }

    private fun requestApp(row: Row.App) {
        val pkg = row.app.packageName
        val deadline = Graph.settings.window().lands(Instant.now()).toEpochMilli()
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.app_request_title, row.app.label))
            .setMessage(getString(R.string.app_request_message, pkg, Ui.dateTime(deadline)))
            .setPositiveButton(R.string.app_request) { _, _ ->
                applyChange { Graph.directives.apply("allowapp $pkg", Instant.now()) }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .setNeutralButton(R.string.app_block) { _, _ -> confirmBlock(row) }
            .show()
    }

    private fun confirmBlock(row: Row.App) {
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.app_block_title, row.app.label))
            .setMessage(R.string.app_block_message)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.app_block) { _, _ ->
                applyChange { Graph.directives.apply("blockapp ${row.app.packageName}", Instant.now()) }
            }.show()
    }

    private fun applyChange(change: suspend () -> Directives.Result) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                change().also { if (it.ok) Graph.coordinator.refresh("directive") }
            }
            Toast.makeText(this@BlockingActivity, result.toString(), Toast.LENGTH_LONG).show()
            reload()
            if (result.ok) b.list.scrollToPosition(0)
        }
    }

    /** ALLOW -> FOCUS_ONLY -> ALWAYS -> (back to default if allowed). Relaxing is refused while locked. */
    private fun cycleApp(row: Row.App) {
        val next = when (row.mode) {
            BlockMode.ALLOW -> BlockMode.FOCUS_ONLY
            BlockMode.FOCUS_ONLY -> BlockMode.ALWAYS
            BlockMode.ALWAYS -> BlockMode.ALLOW
        }
        if (locked() && next.ordinal < row.mode.ordinal) { Ui.toast(this, R.string.locked_toast); return }
        if (next == BlockMode.ALWAYS) { confirmBlock(row); return }
        lifecycleScope.launch {
            val changed = Graph.db.withTransaction {
                val dao = Graph.db.appRules()
                val pkg = row.app.packageName
                // A remote block might have arrived since the row was rendered.
                val rule = dao.all().find { it.packageName == pkg }?.mode
                val current = Graph.policy.decide(row.app, rule, Graph.settings.commitmentStartMillis(), Graph.settings.rules.grantedApps)
                if (locked() && next.ordinal < current.ordinal) return@withTransaction false
                dao.upsert(AppRule(pkg, next))
                true
            }
            if (changed) Graph.coordinator.refresh("app-rule") else Ui.toast(this@BlockingActivity, R.string.locked_toast)
            reload()
        }
    }

    /** A bare host name means `block <host>`; otherwise the line is a [com.focusguard.core.Directives] line. */
    private fun addDomainDialog() {
        val input = TextInputEditText(this).apply { hint = getString(R.string.blocking_domain_hint); setSingleLine() }
        val container = android.widget.FrameLayout(this).apply {
            val pad = (20 * resources.displayMetrics.density).toInt(); setPadding(pad, 0, pad, 0); addView(input)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.blocking_domains)
            .setMessage(R.string.blocking_directive_help)
            .setView(container)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.action_add) { _, _ ->
                val text = input.text?.toString().orEmpty().trim()
                val line = if (text.contains(' ')) text else "block ${DomainFilter.normalize(text)}"
                applyChange { Graph.directives.apply(line, Instant.now()) }
            }
            .show()
    }

    private fun removeDomain(rule: DomainRule) {
        if (locked()) { Ui.toast(this, R.string.locked_toast); return }
        MaterialAlertDialogBuilder(this)
            .setMessage(getString(R.string.commitment_delete_confirm, rule.host))
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.action_delete) { _, _ ->
                lifecycleScope.launch { Graph.db.domainRules().delete(rule.host); reload() }
            }
            .show()
    }

    private class Adapter(private val onClick: (Row) -> Unit) : RecyclerView.Adapter<Adapter.VH>() {
        private var items: List<Row> = emptyList()

        fun submit(list: List<Row>) { items = list; notifyDataSetChanged() }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) =
            VH(ItemTwoLinesBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun getItemCount() = items.size

        override fun onBindViewHolder(h: VH, position: Int) {
            val row = items[position]
            val ctx = h.b.root.context
            h.b.root.setOnClickListener(null)
            h.b.root.isClickable = false
            h.b.trailing.text = ""
            h.b.sub.visibility = View.GONE
            h.b.title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge)
            when (row) {
                is Row.Status -> {
                    h.b.title.text = row.text
                    h.b.title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                }
                is Row.Pending -> {
                    h.b.title.text = row.label
                    h.b.sub.visibility = View.VISIBLE
                    h.b.sub.text = ctx.getString(R.string.app_pending_time, Ui.dateTime(row.deadline), row.pkg)
                    h.b.trailing.setText(R.string.app_cancel)
                    h.b.trailing.setTextColor(ctx.getColor(R.color.primary))
                    h.b.root.setOnClickListener { onClick(row) }
                }
                is Row.Header -> {
                    h.b.title.text = row.title
                    h.b.title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium)
                }
                is Row.App -> {
                    h.b.title.text = row.app.label
                    h.b.sub.visibility = View.VISIBLE
                    val mode = ctx.getString(
                        when (row.mode) {
                            BlockMode.ALLOW -> R.string.mode_allow
                            BlockMode.FOCUS_ONLY -> R.string.mode_focus
                            BlockMode.ALWAYS -> R.string.mode_always
                        }
                    )
                    h.b.sub.text = if (row.requestable) "$mode\n${row.app.packageName}" else row.app.packageName
                    h.b.trailing.text = if (row.requestable) ctx.getString(R.string.app_request) else mode
                    h.b.trailing.setTextColor(ctx.getColor(when {
                        row.requestable -> R.color.primary
                        row.mode == BlockMode.ALLOW -> R.color.muted
                        else -> R.color.warn
                    }))
                    h.b.root.isClickable = true
                    h.b.root.setOnClickListener { onClick(row) }
                }
                is Row.Domain -> {
                    h.b.title.text = row.rule.host
                    h.b.title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge)
                    h.b.sub.visibility = View.GONE
                    h.b.trailing.text = ctx.getString(R.string.mode_always)
                    h.b.trailing.setTextColor(ctx.getColor(R.color.warn))
                    h.b.root.isClickable = true
                    h.b.root.setOnClickListener { onClick(row) }
                }
            }
        }

        class VH(val b: ItemTwoLinesBinding) : RecyclerView.ViewHolder(b.root)
    }
}
