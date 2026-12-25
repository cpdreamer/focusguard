package com.focusguard

import android.content.Context
import android.content.ContextWrapper
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.focusguard.core.Directives
import com.focusguard.core.RulesStore
import com.focusguard.data.AppDatabase
import com.focusguard.data.AppRule
import com.focusguard.data.BlockMode
import com.focusguard.data.Settings
import com.focusguard.net.FilterStore
import com.focusguard.policy.PolicyController
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Duration
import java.time.Instant

@RunWith(AndroidJUnit4::class)
class AppWindowTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = object : ContextWrapper(instrumentation.targetContext) {
        override fun getSharedPreferences(name: String, mode: Int) =
            super.getSharedPreferences("test-window", mode)
    }
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val policy = PolicyController(context)
    private val pkg = instrumentation.context.packageName
    private val settings = Settings(context)
    private val now = Instant.parse("2026-12-24T18:00:00Z")

    private fun directives(): Directives {
        val reloaded = Settings(context)
        return Directives(RulesStore(reloaded, db, policy, FilterStore(context, db.domainRules(), reloaded)))
    }

    @After fun cleanup() {
        db.close()
        context.getSharedPreferences("test-window", Context.MODE_PRIVATE).edit().clear().commit()
    }

    @Test fun focusRuleAndWebsiteUseTheSameDeadlineAcrossReloads() = runBlocking {
        settings.startCommitment(now, Duration.ofDays(3))
        db.appRules().upsert(AppRule(pkg, BlockMode.FOCUS_ONLY))
        assertTrue(directives().apply("allowapp $pkg", now).ok)
        assertTrue(directives().apply("allow study.example", now).ok)
        val deadline = settings.window().lands(now)
        assertEquals(deadline.toEpochMilli(), settings.rules.pendingApps[pkg])
        assertEquals(deadline.toEpochMilli(), settings.rules.pending["study.example"])
        directives().promote(deadline.minusMillis(1))
        assertEquals(BlockMode.FOCUS_ONLY, db.appRules().all().single().mode)
        assertFalse(pkg in settings.rules.grantedApps)
        directives().promote(deadline)
        assertTrue(db.appRules().all().isEmpty())
        assertTrue(pkg in settings.rules.grantedApps)
        assertTrue("study.example" in settings.rules.granted)
        val app = policy.installedApp(pkg)!!
        assertEquals(BlockMode.ALLOW, policy.decide(app, null, app.firstInstallMillis - 1, settings.rules.grantedApps))
        assertEquals(BlockMode.ALWAYS, policy.decide(app, null, app.firstInstallMillis - 1))
    }

    @Test fun explicitBlockAndBuiltInBlocksCannotBeRequested() = runBlocking {
        db.appRules().upsert(AppRule(pkg, BlockMode.ALWAYS))
        assertFalse(directives().apply("allowapp $pkg", now).ok)
        val app = policy.installedApp(pkg)!!
        assertFalse(policy.canRequest(app.copy(isBrowser = true), BlockMode.FOCUS_ONLY))
        assertFalse(policy.canRequest(app.copy(packageName = "com.google.android.youtube"), null))
        assertTrue(settings.rules.pendingApps.isEmpty())
    }
}
