package com.focusguard

import android.content.Context
import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.focusguard.core.Escrow
import com.focusguard.data.Settings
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

    @Test fun releaseDoesNotShortenEscrowWaitOrCarryOverToNextCommitment() {
        commit()
        settings.escrowPassword = "test-only"
        val revealAt = now.plus(Duration.ofHours(72))
        settings.escrowDueMillis = revealAt.toEpochMilli()
        assertTrue(settings.requestEmergencyRelease(now))
        settings.finishRelease(deadline)
        assertNull(settings.releaseAt())
        assertFalse(settings.isProvisioned())
        assertFalse(settings.isCommitmentActive(deadline))
        fun revealed(at: Instant) = Escrow.revealed(true, settings.escrowDueMillis, at.toEpochMilli(), settings.escrowLocked(at))
        assertFalse(revealed(deadline))
        assertTrue(revealed(revealAt))
        settings.escrowTime(deadline, now.plus(week))
        assertFalse(settings.escrowLocked(now.plus(week)))
        assertTrue(settings.startCommitment(deadline, week))
        assertFalse(settings.isReleaseDue(deadline))
    }

    @Test fun earlyReleaseIgnoresUserClockForBothEscrowDeadlines() {
        commit()
        settings.escrowPassword = "test-only"
        settings.escrowDueMillis = now.plus(Duration.ofHours(72)).toEpochMilli()
        settings.finishRelease(deadline)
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
