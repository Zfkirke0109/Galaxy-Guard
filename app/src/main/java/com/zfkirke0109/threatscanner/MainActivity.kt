package com.zfkirke0109.threatscanner

import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import com.zfkirke0109.threatscanner.details.Details
import com.zfkirke0109.threatscanner.details.DetailsActivity
import com.zfkirke0109.threatscanner.details.NoticesActivity
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.files.FolderState
import com.zfkirke0109.threatscanner.files.FolderText
import com.zfkirke0109.threatscanner.packages.InventoryConsent
import com.zfkirke0109.threatscanner.packages.InventoryScope
import com.zfkirke0109.threatscanner.packages.InventoryState
import com.zfkirke0109.threatscanner.packages.InventoryText
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

class MainActivity : ComponentActivity() {
    private val model: ScanViewModel by viewModels()
    private val updatesModel: UpdatesViewModel by viewModels()
    private val inventoryModel: InventoryViewModel by viewModels()
    private val folderModel: FolderViewModel by viewModels()
    private val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.scan(uri)
    }

    /** Issue 11.2: the system folder picker. The grant it returns is used for one scan and never made persistent. */
    private val folderPicker = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) folderModel.scan(uri)
    }
    private var notice: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        padForSystemBars(findViewById(R.id.root))
        val pick = findViewById<Button>(R.id.pick)
        val cancel = findViewById<Button>(R.id.cancel)
        val status = findViewById<TextView>(R.id.status)
        val checkApps = findViewById<Button>(R.id.check_apps)
        val stopApps = findViewById<Button>(R.id.stop_apps)
        val apps = findViewById<TextView>(R.id.apps_status)
        val pickFolder = findViewById<Button>(R.id.pick_folder)
        val stopFolder = findViewById<Button>(R.id.stop_folder)
        val folder = findViewById<TextView>(R.id.folder_status)
        val fileDetails = findViewById<Button>(R.id.file_details)
        val folderDetails = findViewById<Button>(R.id.folder_details)
        val appsDetails = findViewById<Button>(R.id.apps_details)
        pick.setOnClickListener { open(picker, arrayOf("*/*")) }
        cancel.setOnClickListener { model.cancel() }
        checkApps.setOnClickListener { checkInstalledApps() }
        stopApps.setOnClickListener { inventoryModel.stop() }
        pickFolder.setOnClickListener { open(folderPicker, null) }
        stopFolder.setOnClickListener { folderModel.stop() }
        // Issue 11.3: each result held in memory opens whole on the details screen.
        fileDetails.setOnClickListener { (model.state.value as? ScreenState.Done)?.let { showDetails(Details.File(it)) } }
        folderDetails.setOnClickListener { (folderModel.state.value as? FolderState.Done)?.let { showDetails(Details.Folder(it.result)) } }
        appsDetails.setOnClickListener { (inventoryModel.state.value as? InventoryState.Done)?.let { showDetails(Details.Apps(it.result)) } }
        for ((button, privacy) in listOf(R.id.licenses to false, R.id.privacy to true)) {
            findViewById<Button>(button).setOnClickListener {
                startActivity(Intent(this, NoticesActivity::class.java).putExtra(NoticesActivity.PRIVACY, privacy))
            }
        }
        // One read at a time: a file scan, a folder scan and a check of installed apps do not run together.
        val controls = {
            val scanning = model.state.value == ScreenState.Busy
            val checking = inventoryModel.state.value as? InventoryState.Busy
            val listing = folderModel.state.value as? FolderState.Busy
            val idle = !scanning && checking == null && listing == null
            pick.isEnabled = idle
            checkApps.isEnabled = idle
            pickFolder.isEnabled = idle
            cancel.visibility = if (scanning) View.VISIBLE else View.GONE
            stopApps.visibility = if (checking != null) View.VISIBLE else View.GONE
            stopApps.isEnabled = checking?.stopping == false
            stopFolder.visibility = if (listing != null) View.VISIBLE else View.GONE
            stopFolder.isEnabled = listing?.stopping == false
        }
        model.state.observe(this) { current ->
            status.text = ReportText.render(this, current)
            // A file that was not read whole has no verdict, and so nothing more to show.
            fileDetails.visibility = visibleIf(current is ScreenState.Done && current.report.coverage == Coverage.COMPLETE)
            controls()
        }
        inventoryModel.state.observe(this) { current ->
            apps.text = InventoryText.render(this, current)
            appsDetails.visibility = visibleIf(current is InventoryState.Done)
            controls()
        }
        folderModel.state.observe(this) { current ->
            folder.text = FolderText.render(this, current)
            // After a restart only the summary was kept, which has no details.
            folderDetails.visibility = visibleIf(current is FolderState.Done)
            controls()
        }
        showUpdates()
    }

    override fun onStart() {
        super.onStart()
        // The 72-hour warning depends on the time, so look again whenever the screen returns.
        updatesModel.refresh()
    }

    override fun onDestroy() {
        // Closing the notice with its screen is not consent; the user is asked again at the next check.
        notice?.dismiss()
        super.onDestroy()
    }

    /** Opens one of Android's pickers, or says that this phone has none. */
    private fun <I> open(picker: ActivityResultLauncher<I>, input: I) {
        try {
            picker.launch(input)
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, R.string.picker_missing, Toast.LENGTH_LONG).show()
        }
    }

    /** Checks installed apps once the user has accepted the notice about the list of apps (InventoryConsent). */
    private fun checkInstalledApps() {
        if (notice != null) return
        val consent = InventoryConsent.of(this)
        if (consent.given) {
            inventoryModel.check()
            return
        }
        // Only "Allow and check" is consent. "Not now", back and a tap outside the notice close it.
        notice = AlertDialog.Builder(this)
            .setTitle(R.string.apps_disclosure_title)
            .setMessage(if (InventoryScope.allAppsVisible(this)) R.string.apps_disclosure_all else R.string.apps_disclosure_visible)
            .setPositiveButton(R.string.apps_disclosure_allow) { _, _ ->
                consent.give()
                inventoryModel.check()
            }
            .setNegativeButton(R.string.apps_disclosure_decline, null)
            .setOnDismissListener { notice = null }
            .show()
    }

    /** Issue 11.3: hands one result to the details screen, in memory only, and opens it. */
    private fun showDetails(details: Details) {
        (application as ThreatScannerApp).details = details
        startActivity(Intent(this, DetailsActivity::class.java))
    }

    private fun visibleIf(shown: Boolean): Int = if (shown) View.VISIBLE else View.GONE

    private fun showUpdates() {
        val warning = findViewById<TextView>(R.id.update_warning)
        val status = findViewById<TextView>(R.id.update_status)
        val updateNow = findViewById<Button>(R.id.update_now)
        val unmetered = findViewById<Switch>(R.id.unmetered_only)
        val formatter = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).withZone(ZoneId.systemDefault())
        val format: (Instant) -> String = formatter::format
        updateNow.setOnClickListener { updatesModel.updateNow() }
        updatesModel.view.observe(this) { view ->
            status.text = UpdateStatusText.render(this, view, format)
            val stale = UpdateStatusText.warning(this, view, Instant.now(), format)
            warning.text = stale
            warning.visibility = if (stale == null) View.GONE else View.VISIBLE
            val controls = if (view.configured) View.VISIBLE else View.GONE
            updateNow.visibility = controls
            updateNow.isEnabled = !view.checking
            unmetered.visibility = controls
            unmetered.setOnCheckedChangeListener(null)
            unmetered.isChecked = view.unmeteredOnly
            unmetered.setOnCheckedChangeListener { _, checked -> updatesModel.setUnmeteredOnly(checked) }
        }
    }
}
