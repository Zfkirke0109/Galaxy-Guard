package com.zfkirke0109.threatscanner.files

import android.os.SystemClock
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.lifecycle.Observer
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zfkirke0109.threatscanner.FixtureTreeProvider
import com.zfkirke0109.threatscanner.FolderViewModel
import com.zfkirke0109.threatscanner.MainActivity
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.engine.report.FolderEvent
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Issue 13.4: the folder scan of the shared fixture folder on a device, through the main screen's own view model, the
 * debug documents provider and Android's documents contract, without the system picker. The Stop button ends the scan
 * on time while the provider holds an open, whether the provider ends the open on its signal or ignores it.
 */
@RunWith(AndroidJUnit4::class)
class FolderScanOnDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    @After
    fun reset() = FixtureTreeProvider.reset()

    @Test
    fun aWholeScanDecidesEveryDocumentAndEveryFileInTheZip() = withScreen { scenario, model ->
        val tree = FolderFixture.build(context)
        val (ended, _) = awaitEnd(model) { instrumentation.runOnMainSync { model.scan(tree) } }
        FolderFixture.checkWhole(done(ended).result)
        checkShown(scenario, done(ended))
    }

    @Test
    fun aStopDuringAnOpenThatEndsOnItsSignalEndsTheScanWithinTwoSeconds() = withScreen { scenario, model ->
        val hold = FixtureTreeProvider.Hold()
        val (ended, took) = stopDuring(scenario, model, hold)
        assertTrue("$took ms", took < FolderFixture.STOP_MS)
        assertEquals("the provider saw the signal cancelled", 0L, hold.cancelled.count)
        FolderFixture.checkStopped(ended.result, FolderEvent.CANCELLED)
        checkShown(scenario, ended)
    }

    @Test
    fun aStopDuringAnOpenThatIgnoresItsSignalEndsTheScanWithinTheGracePeriodAndTwoSeconds() = withScreen { scenario, model ->
        val hold = FixtureTreeProvider.Hold(ignoresSignal = true)
        val (ended, took) = stopDuring(scenario, model, hold)
        assertTrue("$took ms", took < FolderFixture.IGNORED_STOP_MS)
        assertEquals("the provider saw the signal cancelled", 0L, hold.cancelled.count)
        assertEquals("the open is still held", 1L, hold.release.count)
        FolderFixture.checkStopped(ended.result, FolderEvent.CANCELLED)
        checkShown(scenario, ended)
    }

    /** Scans the fixture folder, taps Stop once the open of self-test.txt waits on [hold], and times the scan's end from the tap. */
    private fun stopDuring(
        scenario: ActivityScenario<MainActivity>,
        model: FolderViewModel,
        hold: FixtureTreeProvider.Hold,
    ): Pair<FolderState.Done, Long> {
        val tree = FolderFixture.build(context, hold)
        instrumentation.runOnMainSync { model.scan(tree) }
        assertTrue("the scan reached the held open", hold.reached.await(TIMEOUT_S, TimeUnit.SECONDS))
        var tappedAt = 0L
        val (ended, at) = awaitEnd(model) {
            scenario.onActivity {
                tappedAt = SystemClock.elapsedRealtime()
                it.findViewById<Button>(R.id.stop_folder).performClick()
            }
        }
        return done(ended) to at - tappedAt
    }

    /**
     * Runs [action] on the instrumentation thread and waits for the scan to end: how it ended, and when, on the main
     * thread's clock. The view model's state changes on the main thread only, so [action] must start or stop the scan there.
     */
    private fun awaitEnd(model: FolderViewModel, action: () -> Unit): Pair<FolderState.Ended, Long> {
        val end = CountDownLatch(1)
        var ended: FolderState.Ended? = null
        var at = 0L
        val observer = Observer<FolderState> { state ->
            if (state is FolderState.Ended && ended == null) {
                at = SystemClock.elapsedRealtime()
                ended = state
                end.countDown()
            }
        }
        instrumentation.runOnMainSync { model.state.observeForever(observer) }
        try {
            action()
            assertTrue("the scan did not end", end.await(TIMEOUT_S, TimeUnit.SECONDS))
        } finally {
            instrumentation.runOnMainSync { model.state.removeObserver(observer) }
        }
        return checkNotNull(ended) to at
    }

    private fun done(ended: FolderState.Ended) = ended as? FolderState.Done ?: throw AssertionError("The scan ended as $ended")

    /** The main screen says how the scan ended, offers its details, and no longer offers Stop. */
    private fun checkShown(scenario: ActivityScenario<MainActivity>, ended: FolderState.Done) = scenario.onActivity {
        assertEquals(FolderText.render(it, ended), it.findViewById<TextView>(R.id.folder_status).text.toString())
        assertEquals(View.VISIBLE, it.findViewById<View>(R.id.folder_details).visibility)
        assertEquals(View.GONE, it.findViewById<View>(R.id.stop_folder).visibility)
    }

    private fun withScreen(body: (ActivityScenario<MainActivity>, FolderViewModel) -> Unit) =
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var model: FolderViewModel? = null
            scenario.onActivity { model = ViewModelProvider(it)[FolderViewModel::class.java] }
            body(scenario, checkNotNull(model))
        }

    private companion object {
        const val TIMEOUT_S = 120L
    }
}
