package com.focusguard.data

import android.content.Context
import android.content.SharedPreferences
import com.focusguard.core.RuleBook
import com.focusguard.core.Window
import java.time.Duration
import java.time.Instant
import java.time.ZoneId

/**
 * Small typed wrapper over SharedPreferences for configuration and the lock state.
 *
 * Lock model: the user commits for a fixed period (default 7 days). While the commitment is
 * active, rules can only get stricter, except through the daily [window]: an `allow` lands there
 * and nowhere else. Once the commitment has ended, the user can renew, adjust, or release the
 * device from the app. During a commitment the in-app emergency exit takes 24 hours.
 */
class Settings(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("focusguard", Context.MODE_PRIVATE)

    fun isProvisioned(): Boolean = prefs.getBoolean(KEY_PROVISIONED, false)
    fun setProvisioned(v: Boolean) = prefs.edit().putBoolean(KEY_PROVISIONED, v).apply()

    fun commitmentEnd(): Instant? =
        prefs.getLong(KEY_COMMIT_END, -1L).takeIf { it > 0 }?.let(Instant::ofEpochMilli)

    /**
     * Starts (or renews) a commitment. Rules (block list, app rules, [rules]) carry over: what was
     * tightened stays tightened, what was granted through the window stays granted. The window's
     * UTC offset is frozen now.
     */
    @Synchronized
    fun startCommitment(now: Instant, duration: Duration, windowRange: String = Window.DEFAULT_RANGE): Boolean {
        if (releaseAt() != null) return false
        prefs.edit()
            .putLong(KEY_COMMIT_START, now.toEpochMilli())
            .putLong(KEY_COMMIT_END, now.plus(duration).toEpochMilli())
            .putString(KEY_WINDOW, Window.of(windowRange, ZoneId.systemDefault(), now).toString())
            .apply()
        return true
    }

    /**
     * Allow-only web filtering (default). Switching it off is loosening: refused while committed.
     */
    fun allowOnly(): Boolean = prefs.getBoolean(KEY_ALLOW_ONLY, true)
    fun setAllowOnly(v: Boolean, now: Instant): Boolean {
        if (!v && isCommitmentActive(now)) return false
        prefs.edit().putBoolean(KEY_ALLOW_ONLY, v).apply()
        return true
    }

    /** The daily loosening window; the default range in the current zone if none was frozen yet. */
    fun window(): Window =
        prefs.getString(KEY_WINDOW, null)?.let { runCatching { Window.parse(it) }.getOrNull() }
            ?: Window.of(Window.DEFAULT_RANGE, ZoneId.systemDefault(), Instant.now())

    var rules: RuleBook
        get() = RuleBook(
            granted = prefs.getStringSet(KEY_GRANTED, emptySet()) ?: emptySet(),
            unallowed = prefs.getStringSet(KEY_UNALLOWED, emptySet()) ?: emptySet(),
            pending = pendingMap(KEY_PENDING),
            grantedApps = prefs.getStringSet(KEY_GRANTED_APPS, emptySet()) ?: emptySet(),
            pendingApps = pendingMap(KEY_PENDING_APPS),
        )
        set(v) = prefs.edit()
            .putStringSet(KEY_GRANTED, v.granted)
            .putStringSet(KEY_UNALLOWED, v.unallowed)
            .putStringSet(KEY_PENDING, v.pending.map { (h, t) -> "$h|$t" }.toSet())
            .putStringSet(KEY_GRANTED_APPS, v.grantedApps)
            .putStringSet(KEY_PENDING_APPS, v.pendingApps.map { (p, t) -> "$p|$t" }.toSet())
            .apply()

    private fun pendingMap(key: String): Map<String, Long> =
        (prefs.getStringSet(key, emptySet()) ?: emptySet()).mapNotNull { e ->
            val bar = e.lastIndexOf('|')
            if (bar < 0) null else e.substring(bar + 1).toLongOrNull()?.let { e.substring(0, bar) to it }
        }.toMap()

    /** Remote config lines already applied this commitment (each line is applied once). */
    var escrowAccount: String
        get() = prefs.getString(KEY_ESCROW_ACCOUNT, "") ?: ""
        set(v) = prefs.edit().putString(KEY_ESCROW_ACCOUNT, v).apply()
    var escrowPassword: String
        get() = prefs.getString(KEY_ESCROW_PASSWORD, "") ?: ""
        set(v) = prefs.edit().putString(KEY_ESCROW_PASSWORD, v).apply()
    var escrowToken: String
        get() = prefs.getString(KEY_ESCROW_TOKEN, "") ?: ""
        set(v) = prefs.edit().putString(KEY_ESCROW_TOKEN, v).apply()
    var escrowDueMillis: Long
        get() = prefs.getLong(KEY_ESCROW_DUE, -1)
        set(v) = prefs.edit().putLong(KEY_ESCROW_DUE, v).apply()

    var planText: String
        get() = prefs.getString(KEY_PLAN_TEXT, "") ?: ""
        set(v) = prefs.edit().putString(KEY_PLAN_TEXT, v).apply()
    var planShown: Set<String>
        get() = prefs.getStringSet(KEY_PLAN_SHOWN, emptySet()) ?: emptySet()
        set(v) = prefs.edit().putStringSet(KEY_PLAN_SHOWN, v).apply()

    var configSeen: Set<String>
        get() = prefs.getStringSet(KEY_CONFIG_SEEN, emptySet()) ?: emptySet()
        set(v) = prefs.edit().putStringSet(KEY_CONFIG_SEEN, v).apply()

    /** Epoch millis when the (first) commitment started; -1 if none. Apps installed later are blocked. */
    fun commitmentStartMillis(): Long = prefs.getLong(KEY_COMMIT_START, -1L)

    /** Every package we have ever suspended, so it is always re-evaluated (and released) later. */
    var managedPackages: Set<String>
        get() = prefs.getStringSet(KEY_MANAGED, emptySet()) ?: emptySet()
        set(v) = prefs.edit().putStringSet(KEY_MANAGED, v).apply()

    fun isCommitmentActive(now: Instant): Boolean = commitmentEnd()?.isAfter(now) == true

    /**
     * Lengthens a running commitment to end at now + [duration]. Stricter only: refused if that is
     * not later than the current end. Start, window and rules are untouched.
     */
    @Synchronized
    fun extendCommitment(now: Instant, duration: Duration): Boolean {
        if (releaseAt() != null) return false
        val current = commitmentEnd() ?: return false
        val end = now.plus(duration)
        if (!end.isAfter(current)) return false
        prefs.edit().putLong(KEY_COMMIT_END, end.toEpochMilli()).apply()
        return true
    }

    fun releaseAt(): Instant? =
        prefs.getLong(KEY_RELEASE_AT, -1L).takeIf { it > 0 }?.let(Instant::ofEpochMilli)

    @Synchronized
    fun requestEmergencyRelease(now: Instant): Boolean {
        if (!isProvisioned() || !isCommitmentActive(now) || releaseAt() != null) return false
        val deadline = now.plus(Duration.ofHours(24))
        prefs.edit().putLong(KEY_RELEASE_AT, deadline.toEpochMilli())
            .putBoolean(KEY_RELEASE_UNLOCKS_ESCROW, true).apply()
        return true
    }

    @Synchronized
    fun cancelEmergencyRelease(now: Instant): Boolean {
        if (releaseAt()?.isAfter(now) != true) return false
        prefs.edit().remove(KEY_RELEASE_AT).remove(KEY_RELEASE_UNLOCKS_ESCROW).apply()
        return true
    }

    /** Immediate release after expiry, or via the privileged ADB receiver. */
    @Synchronized
    fun requestRelease(now: Instant, force: Boolean = false): Boolean {
        if (!force && isCommitmentActive(now)) return false
        prefs.edit().putLong(KEY_RELEASE_AT, now.toEpochMilli())
            .remove(KEY_RELEASE_UNLOCKS_ESCROW).apply()
        return true
    }

    fun isReleaseDue(now: Instant): Boolean = releaseAt()?.let { !it.isAfter(now) } == true

    val needsEscrowTimeCheck: Boolean get() = prefs.contains(KEY_ESCROW_LOCK_END)

    @Synchronized
    fun escrowTime(wall: Instant, network: Instant?): Instant? {
        if (!needsEscrowTimeCheck) return wall
        // After early release the user can set the wall clock. Never fall back to it.
        if (network == null) return null
        if (network.toEpochMilli() >= prefs.getLong(KEY_ESCROW_LOCK_END, -1)) {
            prefs.edit().remove(KEY_ESCROW_LOCK_END).apply()
        }
        return network
    }

    fun escrowLocked(now: Instant): Boolean = isCommitmentActive(now) || needsEscrowTimeCheck

    /** Called after Device Owner is gone. Returns whether to notify about the saved backup. */
    @Synchronized
    fun finishRelease(now: Instant): Boolean {
        if (!isReleaseDue(now)) return false
        // A forced release or an older build's request did not authorize password access.
        val unlockEscrow = prefs.getBoolean(KEY_RELEASE_UNLOCKS_ESCROW, false) &&
            escrowPassword.isNotEmpty() && !needsEscrowTimeCheck
        val edit = prefs.edit()
        if (unlockEscrow) {
            edit.remove(KEY_ESCROW_DUE)
        } else if (escrowPassword.isNotEmpty() && isCommitmentActive(now)) {
            val end = maxOf(prefs.getLong(KEY_ESCROW_LOCK_END, -1), prefs.getLong(KEY_COMMIT_END, -1))
            edit.putLong(KEY_ESCROW_LOCK_END, end)
        }
        // Flush before the guard process can exit, so a later setup never replays this release.
        val saved = edit.remove(KEY_COMMIT_END).remove(KEY_COMMIT_START).remove(KEY_RELEASE_AT)
            .remove(KEY_RELEASE_UNLOCKS_ESCROW).putBoolean(KEY_PROVISIONED, false).commit()
        if (!saved) android.util.Log.e("Settings", "Failed to persist released state")
        return saved && unlockEscrow
    }

    /** Minutes from midnight. Defaults: sleep 23:00 -> 07:00. */
    var bedtimeMinute: Int
        get() = prefs.getInt(KEY_BEDTIME, 23 * 60)
        set(v) = prefs.edit().putInt(KEY_BEDTIME, v).apply()

    var wakeMinute: Int
        get() = prefs.getInt(KEY_WAKE, 7 * 60)
        set(v) = prefs.edit().putInt(KEY_WAKE, v).apply()

    /** Evening time at which "plan tomorrow" pops. */
    var planningMinute: Int
        get() = prefs.getInt(KEY_PLANNING, 21 * 60 + 30)
        set(v) = prefs.edit().putInt(KEY_PLANNING, v).apply()

    /** Minimum minutes of study per day to count for the streak. */
    var dailyMinimumMinutes: Int
        get() = prefs.getInt(KEY_DAILY_MIN, 45)
        set(v) = prefs.edit().putInt(KEY_DAILY_MIN, v).apply()

    /** Length of one study block in minutes. */
    var blockMinutes: Int
        get() = prefs.getInt(KEY_BLOCK_MIN, 50)
        set(v) = prefs.edit().putInt(KEY_BLOCK_MIN, v).apply()

    var breakMinutes: Int
        get() = prefs.getInt(KEY_BREAK_MIN, 10)
        set(v) = prefs.edit().putInt(KEY_BREAK_MIN, v).apply()

    /** Whether web filtering (VPN) is enabled. Cannot be disabled while committed. */
    var webFilterEnabled: Boolean
        get() = prefs.getBoolean(KEY_WEB_FILTER, true)
        set(v) = prefs.edit().putBoolean(KEY_WEB_FILTER, v).apply()

    /** Id of the task currently shown as "now", and when that slot started. */
    var currentTaskId: Long
        get() = prefs.getLong(KEY_CURRENT_TASK, -1L)
        set(v) = prefs.edit().putLong(KEY_CURRENT_TASK, v).apply()

    var currentSlotStart: Long
        get() = prefs.getLong(KEY_SLOT_START, -1L)
        set(v) = prefs.edit().putLong(KEY_SLOT_START, v).apply()

    var currentSlotEnd: Long
        get() = prefs.getLong(KEY_SLOT_END, -1L)
        set(v) = prefs.edit().putLong(KEY_SLOT_END, v).apply()

    /** True once the user tapped "Start" on the current slot: its time then counts as worked. */
    var currentStarted: Boolean
        get() = prefs.getBoolean(KEY_SLOT_STARTED, false)
        set(v) = prefs.edit().putBoolean(KEY_SLOT_STARTED, v).apply()

    /** Epoch millis until which the user asked for a break from reminders (after "slipped"). */
    var snoozeUntil: Long
        get() = prefs.getLong(KEY_SNOOZE, -1L)
        set(v) = prefs.edit().putLong(KEY_SNOOZE, v).apply()

    /** Epoch day (LocalDate.toEpochDay) of the last day where planning prompt was answered. */
    var lastPlannedEpochDay: Long
        get() = prefs.getLong(KEY_LAST_PLANNED, -1L)
        set(v) = prefs.edit().putLong(KEY_LAST_PLANNED, v).apply()

    /** Sorted task ids of the last "cannot finish in time" warning, to warn only on change. */
    var lastInfeasibleKey: String
        get() = prefs.getString(KEY_LAST_INFEASIBLE, "") ?: ""
        set(v) = prefs.edit().putString(KEY_LAST_INFEASIBLE, v).apply()

    var lastReviewEpochDay: Long
        get() = prefs.getLong(KEY_LAST_REVIEW, -1L)
        set(v) = prefs.edit().putLong(KEY_LAST_REVIEW, v).apply()

    /** Commitment end (epoch millis) for which the "commitment over" prompt was already shown. */
    var commitmentOverNotifiedEnd: Long
        get() = prefs.getLong(KEY_COMMIT_OVER_NOTIFIED, -1L)
        set(v) = prefs.edit().putLong(KEY_COMMIT_OVER_NOTIFIED, v).apply()

    /**
     * 21-digit Google account ID that alone can finish setup after a recovery-menu reset
     * (Factory Reset Protection policy, see PolicyController.applyFrp). Null = no policy.
     */
    var frpAccountId: String?
        get() = prefs.getString(KEY_FRP_ACCOUNT, null)
        set(v) = prefs.edit().putString(KEY_FRP_ACCOUNT, v).apply()

    companion object {
        val DEFAULT_COMMITMENT: Duration = Duration.ofDays(7)
        /** Lengths offered at commit / renew; the user picks one each time (start short, then longer). */
        const val MAX_COMMITMENT_DAYS = 120

        private const val KEY_PROVISIONED = "provisioned"
        private const val KEY_COMMIT_END = "commit_end"
        private const val KEY_COMMIT_START = "commit_start"
        private const val KEY_MANAGED = "managed_pkgs"
        private const val KEY_RELEASE_AT = "release_at"
        private const val KEY_RELEASE_UNLOCKS_ESCROW = "release_unlocks_escrow"
        private const val KEY_BEDTIME = "bedtime"
        private const val KEY_WAKE = "wake"
        private const val KEY_PLANNING = "planning"
        private const val KEY_DAILY_MIN = "daily_min"
        private const val KEY_BLOCK_MIN = "block_min"
        private const val KEY_BREAK_MIN = "break_min"
        private const val KEY_WEB_FILTER = "web_filter"
        private const val KEY_CURRENT_TASK = "current_task"
        private const val KEY_SLOT_START = "slot_start"
        private const val KEY_SLOT_END = "slot_end"
        private const val KEY_SLOT_STARTED = "slot_started"
        private const val KEY_SNOOZE = "snooze"
        private const val KEY_LAST_PLANNED = "last_planned"
        private const val KEY_LAST_REVIEW = "last_review"
        private const val KEY_LAST_INFEASIBLE = "last_infeasible"
        private const val KEY_COMMIT_OVER_NOTIFIED = "commit_over_notified"
        private const val KEY_ALLOW_ONLY = "allow_only"
        private const val KEY_FRP_ACCOUNT = "frp_account"
        private const val KEY_WINDOW = "window"
        private const val KEY_GRANTED = "granted"
        private const val KEY_UNALLOWED = "unallowed"
        private const val KEY_PENDING = "pending"
        private const val KEY_GRANTED_APPS = "granted_apps"
        private const val KEY_PENDING_APPS = "pending_apps"
        private const val KEY_CONFIG_SEEN = "config_seen"
        private const val KEY_PLAN_TEXT = "plan_text"
        private const val KEY_ESCROW_ACCOUNT = "escrow_account"
        private const val KEY_ESCROW_PASSWORD = "escrow_password"
        private const val KEY_ESCROW_TOKEN = "escrow_token"
        private const val KEY_ESCROW_DUE = "escrow_due"
        private const val KEY_ESCROW_LOCK_END = "escrow_lock_end"
        private const val KEY_PLAN_SHOWN = "plan_shown"
    }
}
