package com.focusguard

import android.content.Context
import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.focusguard.core.Coordinator
import com.focusguard.core.Escrow
import com.focusguard.core.Graph
import com.focusguard.data.Settings
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Duration
import java.time.Instant

@RunWith(AndroidJUnit4::class)
class EmergencyReleaseTest {
    // Never schedule a release in the installed app's preferences.
    private val context = object : ContextWrapper(InstrumentationRegistry.getInstrumentation().targetContext) {
        override fun getSharedPreferences(name: String, mode: Int) =
            super.getSharedPreferences("test-release", mode)
    }
    private val settings = Settings(context)
    private val now = Instant.parse("2026-03-28T12:00:00Z")
    private val deadline = now.plusSeconds(86400)
    private val week = Duration.ofDays(7)

    @Before
    @After
    fun reset() {
        context.getSharedPreferences("test-release", Context.MODE_PRIVATE).edit().clear().commit()
    }

    private fun commit(duration: Duration = week) {
        assertTrue(settings.startCommitment(now, duration))
        settings.setProvisioned(true)
    }

    @Test fun deadlineSurvivesReloadAndDoesNotMove() {
        commit()
        assertFalse(settings.requestRelease(now))
        assertTrue(settings.requestEmergencyRelease(now))
        val reloaded = Settings(context)
        assertFalse(reloaded.requestEmergencyRelease(now.plusSeconds(60)))
        assertFalse(reloaded.extendCommitment(now, week.multipliedBy(2)))
        assertEquals(deadline, reloaded.releaseAt())
        assertTrue(reloaded.isCommitmentActive(deadline))
        assertFalse(reloaded.isReleaseDue(deadline.minusMillis(1)))
        assertTrue(reloaded.isReleaseDue(deadline))
        assertFalse(reloaded.cancelEmergencyRelease(deadline))
        assertTrue(reloaded.isReleaseDue(deadline.plusSeconds(1)))
    }

    @Test fun cancellationLeavesTheCommitmentIntactAndResetsTheWait() {
        commit()
        assertTrue(settings.requestEmergencyRelease(now))
        assertTrue(settings.cancelEmergencyRelease(deadline.minusMillis(1)))
        assertNull(Settings(context).releaseAt())
        assertEquals(now.plus(week), settings.commitmentEnd())
        assertTrue(settings.isProvisioned())
        assertFalse(settings.isReleaseDue(deadline))
        assertTrue(settings.requestEmergencyRelease(deadline))
        assertEquals(deadline.plusSeconds(86400), settings.releaseAt())
    }

    @Test fun earlierExpiryStillPermitsNormalRelease() {
        assertFalse(settings.requestEmergencyRelease(now))
        commit(Duration.ofHours(1))
        assertTrue(settings.requestEmergencyRelease(now))
        val expiry = now.plusSeconds(3600)
        assertFalse(settings.startCommitment(expiry, week))
        assertTrue(settings.cancelEmergencyRelease(expiry))
        assertFalse(settings.requestEmergencyRelease(expiry))
        assertTrue(settings.requestRelease(expiry))
        assertTrue(settings.isReleaseDue(expiry))
    }

    @Test fun privilegedReleaseStillOverridesWait() {
        commit()
        assertTrue(settings.requestEmergencyRelease(now))
        assertTrue(settings.requestRelease(now, force = true))
        assertFalse(settings.cancelEmergencyRelease(now))
        assertTrue(settings.isReleaseDue(now))
    }

    private fun canView(at: Instant, state: Settings = settings) = Escrow.revealed(
        state.escrowPassword.isNotEmpty(), state.escrowDueMillis, at.toEpochMilli(), state.escrowLocked(at)
    )

    @Test fun savedBackupUnlocksOfflineOnlyOnceReleaseFinishes() {
        commit()
        settings.escrowPassword = "test-only"
        assertTrue(settings.requestEmergencyRelease(now))
        assertFalse(settings.finishRelease(deadline.minusMillis(1)))
        assertFalse(canView(deadline.minusMillis(1)))
        assertFalse(canView(deadline)) // Owner removal is still pending.
        assertTrue(Settings(context).finishRelease(deadline))
        val reloaded = Settings(context)
        assertEquals(deadline, reloaded.escrowTime(deadline, null))
        assertTrue(canView(deadline, reloaded))
        assertNull(settings.releaseAt())
        assertFalse(settings.isProvisioned())
        assertFalse(settings.isCommitmentActive(deadline))
    }

    @Test fun staleCancellationCannotInterruptOwnerRemoval() = runBlocking {
        val start = Instant.now()
        val due = start.plus(Duration.ofHours(24))
        assertTrue(settings.startCommitment(start, week))
        settings.setProvisioned(true)
        settings.escrowPassword = "test-only"
        assertTrue(settings.requestEmergencyRelease(start))
        val lock = Mutex()
        val coordinator = Coordinator(context, Graph.db, settings, Graph.policy, Graph.directives, lock)
        val cancellation = lock.withLock {
            // Simulate refresh at the deadline while the UI still sees a pre-deadline clock.
            assertTrue(settings.isReleaseDue(due))
            val tap = async(start = CoroutineStart.UNDISPATCHED) { coordinator.cancelEmergencyRelease() }
            assertFalse(tap.isCompleted)
            assertTrue(settings.finishRelease(due))
            tap
        }
        assertFalse(cancellation.await())
        assertFalse(coordinator.requestRelease())
        assertFalse(Settings(context).isProvisioned())
        assertNull(settings.releaseAt())
        assertTrue(canView(due))
    }

    @Test fun completedReleaseRetiresPendingPasswordRequestBeforeNextCommitment() {
        commit()
        settings.escrowPassword = "test-only"
        val revealAt = now.plus(Duration.ofHours(72))
        settings.escrowDueMillis = revealAt.toEpochMilli()
        assertTrue(settings.requestEmergencyRelease(now))
        assertTrue(settings.finishRelease(deadline))
        assertTrue(canView(deadline))
        assertEquals(-1L, settings.escrowDueMillis)
        assertTrue(settings.startCommitment(deadline, week))
        assertFalse(canView(revealAt))
        assertFalse(settings.isReleaseDue(deadline))
    }

    @Test fun cancellationKeepsIndependentPasswordDeadline() {
        commit()
        settings.escrowPassword = "test-only"
        val revealAt = now.plus(Duration.ofHours(72))
        settings.escrowDueMillis = revealAt.toEpochMilli()
        assertTrue(settings.requestEmergencyRelease(now))
        assertTrue(settings.cancelEmergencyRelease(deadline.minusMillis(1)))
        assertFalse(settings.finishRelease(deadline))
        assertFalse(canView(revealAt.minusMillis(1)))
        assertTrue(canView(revealAt))
    }

    @Test fun noBackupDoesNotPreventReleaseOrReportAPassword() {
        commit()
        assertTrue(settings.requestEmergencyRelease(now))
        assertFalse(settings.finishRelease(deadline))
        assertFalse(settings.isProvisioned())
        assertFalse(canView(deadline))
    }

    @Test fun forcedReleaseIgnoresUserClockForBothEscrowDeadlines() {
        commit()
        settings.escrowPassword = "test-only"
        settings.escrowDueMillis = now.plus(Duration.ofHours(72)).toEpochMilli()
        assertTrue(settings.requestEmergencyRelease(now))
        assertTrue(settings.requestRelease(now, force = true))
        assertFalse(settings.finishRelease(deadline))
        val future = now.plus(week.multipliedBy(2))
        assertNull(settings.escrowTime(future, null))
        val checked = settings.escrowTime(future, deadline)!!
        assertEquals(deadline, checked)
        assertTrue(settings.escrowLocked(future))
        assertFalse(Escrow.revealed(true, settings.escrowDueMillis, checked.toEpochMilli(), settings.escrowLocked(checked)))
        settings.escrowTime(future, now.plus(week))
        assertFalse(settings.needsEscrowTimeCheck)
    }
}
