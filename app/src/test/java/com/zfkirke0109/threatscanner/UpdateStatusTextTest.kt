package com.zfkirke0109.threatscanner

import android.content.Context
import com.zfkirke0109.threatscanner.data.Generation
import com.zfkirke0109.threatscanner.data.SourceRevision
import com.zfkirke0109.threatscanner.updates.UpdateStatus
import com.zfkirke0109.threatscanner.updates.UpdateStatus.Outcome
import java.time.Duration
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Issue 07.3: the status section names the data in use and its dates, the last verified check, the last attempt
 * and the next eligible check, and warns after 72 hours without a verified check. Times are ISO here; the app
 * formats them for the user's locale and zone.
 */
@RunWith(RobolectricTestRunner::class)
class UpdateStatusTextTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()

    @Test
    fun aBuildWithoutARepositoryNamesTheDataInUse() {
        val view = UpdateView(DATA, configured = false, UpdateStatus(null, null, null, null), null, checking = false, unmeteredOnly = false)
        assertEquals(
            "Generation 2, data as of 2026-12-01T00:00:00Z.\n" +
                "alpha: 2 indicators, revision 0123456789ab, source date 2026-11-30T12:00:00Z.\n" +
                "Automatic updates are not available in this build. Scans use the bundled data.",
            UpdateStatusText.render(context, view, Instant::toString),
        )
        // Nothing to warn about: this build never checks.
        assertNull(UpdateStatusText.warning(context, view, T0.plus(Duration.ofDays(400)), Instant::toString))
    }

    @Test
    fun aConfiguredBuildShowsItsChecks() {
        val status = UpdateStatus(T0, UpdateStatus.Attempt(T0.plusSeconds(7200), Outcome.DEFERRED, "TRANSPORT"), T0.plusSeconds(3600), T0.plus(Duration.ofDays(7)))
        val view = UpdateView(DATA, configured = true, status, T0.plus(Duration.ofHours(25)), checking = true, unmeteredOnly = true)
        assertEquals(
            "Generation 2, data as of 2026-12-01T00:00:00Z.\n" +
                "alpha: 2 indicators, revision 0123456789ab, source date 2026-11-30T12:00:00Z.\n" +
                "Last verified check: 2026-12-05T11:00:00Z.\n" +
                "The signed metadata from that check is valid until 2026-12-12T10:00:00Z.\n" +
                "Last check: 2026-12-05T12:00:00Z. The update server could not be reached.\n" +
                "An update check is waiting for a network or running.\n" +
                "Next automatic check: after 2026-12-06T11:00:00Z, when an unmetered network is available.",
            UpdateStatusText.render(context, view, Instant::toString),
        )
        val fresh = view.copy(status = UpdateStatus(T0, null, null, null), nextCheck = null, checking = false, active = null)
        assertEquals(
            "The local indicator database could not be opened.\nNo verified check yet.\nNo check has run yet.",
            UpdateStatusText.render(context, fresh, Instant::toString),
        )
    }

    @Test
    fun seventyTwoHoursWithoutAVerifiedCheckShowWarning() {
        val enabled = UpdateView(DATA, configured = true, UpdateStatus(T0, null, null, null), null, checking = false, unmeteredOnly = false)
        // Counted from the first start until a check is verified...
        assertFalse(UpdateStatusText.overdue(enabled, T0.plus(STALE)))
        assertTrue(UpdateStatusText.overdue(enabled, T0.plus(STALE).plusSeconds(1)))
        // ...then from the latest verified check, whatever the attempts since.
        val verified = enabled.copy(status = UpdateStatus(T0, UpdateStatus.Attempt(T0.plus(Duration.ofHours(70)), Outcome.REJECTED, "VERIFICATION_FAILED"), T0.plus(Duration.ofHours(48)), null))
        assertFalse(UpdateStatusText.overdue(verified, T0.plus(Duration.ofHours(119))))
        assertTrue(UpdateStatusText.overdue(verified, T0.plus(Duration.ofHours(121))))
        assertEquals(
            "No verified update check in over 72 hours. Scans still use the data as of 2026-12-01T00:00:00Z.",
            UpdateStatusText.warning(context, verified, T0.plus(Duration.ofHours(121)), Instant::toString),
        )
        assertNull(UpdateStatusText.warning(context, verified, T0.plus(Duration.ofHours(119)), Instant::toString))
        // A clock set back is not a reason to warn.
        assertFalse(UpdateStatusText.overdue(verified, T0.minus(Duration.ofDays(30))))
        // Never scheduled: nothing to count from.
        assertFalse(UpdateStatusText.overdue(enabled.copy(status = UpdateStatus(null, null, null, null)), T0.plus(Duration.ofDays(30))))
    }

    @Test
    fun everyOutcomeHasPlainWords() {
        val cases = mapOf(
            UpdateStatus.Attempt(T0, Outcome.ACTIVATED, null) to "New data passed verification and is now in use.",
            UpdateStatus.Attempt(T0, Outcome.ALREADY_CURRENT, null) to "The data in use is current.",
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "TRANSPORT") to "The update server could not be reached.",
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "CLOCK") to "The device clock reads earlier than a time already verified. Check the date and time. If they are right, updates go on once that time has come.",
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "LOW_SPACE") to "There was not enough free storage.",
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "REPOSITORY_CHANGED") to "The check did not finish.",
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "UNAVAILABLE") to "The check did not finish.",
            UpdateStatus.Attempt(T0, Outcome.REJECTED, "METADATA_EXPIRED") to "By this device's clock, the update server's signed data has expired, so it was not used. Check the date and time.",
            UpdateStatus.Attempt(T0, Outcome.REJECTED, "VERIFICATION_FAILED") to "The update did not pass verification, so it was not used.",
            UpdateStatus.Attempt(T0, Outcome.REJECTED, "STALE") to "The update did not pass verification, so it was not used.",
            // A reason a later version stored reads as the general case.
            UpdateStatus.Attempt(T0, Outcome.DEFERRED, "SOMETHING_NEW") to "The check did not finish.",
        )
        for ((attempt, words) in cases) {
            val view = UpdateView(DATA, configured = true, UpdateStatus(T0, attempt, null, null), null, checking = false, unmeteredOnly = false)
            assertEquals(attempt.toString(), "Last check: 2026-12-05T10:00:00Z. $words", UpdateStatusText.render(context, view, Instant::toString).lines()[3])
        }
    }

    private companion object {
        val T0: Instant = Instant.parse("2026-12-05T10:00:00Z")
        val STALE: Duration = Duration.ofHours(72)
        /** Synthetic: a source "alpha" with two indicators. */
        val DATA = Generation(
            2, "2026-12-01T00:00:00Z",
            listOf(SourceRevision("alpha", "0123456789abcdef0123", "2026-11-30T12:00:00Z", 2, "", "", "", "", "", "", "", "alpha")),
        )
    }
}
