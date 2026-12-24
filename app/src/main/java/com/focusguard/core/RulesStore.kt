package com.focusguard.core

import com.focusguard.data.AppDatabase
import com.focusguard.data.AppRule
import com.focusguard.data.BlockMode
import com.focusguard.data.DomainRule
import com.focusguard.data.Settings
import com.focusguard.net.FilterStore
import com.focusguard.policy.PolicyController

/** [Directives.Store] backed by the real settings, database, filter and device policy. */
class RulesStore(
    private val settings: Settings,
    private val db: AppDatabase,
    private val policy: PolicyController,
    private val filterStore: FilterStore,
) : Directives.Store {

    override var rules: RuleBook
        get() = settings.rules
        set(v) {
            settings.rules = v
            filterStore.reloadRules()
        }

    override val window: Window get() = settings.window()

    override fun blockedRegardless(host: String): Boolean = filterStore.filter.blockedRegardless(host)

    override suspend fun blockHost(host: String) {
        db.domainRules().upsert(DomainRule(host, blocked = true))
    }

    override suspend fun blockApp(packageName: String): Boolean {
        if (!policy.isInstalled(packageName)) return false
        db.appRules().upsert(AppRule(packageName, BlockMode.ALWAYS))
        return true
    }

    override suspend fun appState(packageName: String): Directives.AppState {
        val userRule = db.appRules().all().firstOrNull { it.packageName == packageName }?.mode
        val app = policy.installedApp(packageName) ?: return Directives.AppState.NOT_INSTALLED
        return when {
            !policy.canRequest(app, userRule) -> Directives.AppState.BLOCKED_FOR_GOOD
            userRule == BlockMode.FOCUS_ONLY -> Directives.AppState.FOCUS_RULE
            else -> Directives.AppState.REQUESTABLE
        }
    }

    override suspend fun clearFocusRule(packageName: String) = db.appRules().deleteFocusRule(packageName)

    override val frpAccount: String? get() = settings.frpAccountId

    override suspend fun setFrpAccount(accountId: String): Boolean {
        if (!policy.applyFrp(accountId)) return false
        settings.frpAccountId = accountId
        return true
    }
}
