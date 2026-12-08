package com.zfkirke0109.threatscanner.details

import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.annotation.StringRes
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.padForSystemBars

/**
 * Issue 11.3: one result, whole, with what the user can do about it. The main screen hands the result over in memory
 * ([ThreatScannerApp.details]) and nothing about it is saved, so once Android has ended the app the screen says the
 * details were not kept. While in front, the screen holds the result it shows, so that a report opened from it reads
 * that result; closing the screen releases it. App Info is Android's own screen, for one app the user picks.
 */
class DetailsActivity : ComponentActivity() {
    private val app get() = application as ThreatScannerApp

    /** The result shown, or null when it was not kept. */
    private var shown: Details? = null

    private var choice: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_details)
        padForSystemBars(findViewById(R.id.details_root))
        val heading = findViewById<TextView>(R.id.details_heading)
        val body = findViewById<TextView>(R.id.details_body)
        val details = app.details
        shown = details
        if (details == null) {
            heading.setText(R.string.details_label)
            body.setText(R.string.details_not_kept)
            for (id in listOf(R.id.details_guidance_heading, R.id.details_guidance)) findViewById<View>(id).visibility = View.GONE
            return
        }
        heading.text = DetailsText.heading(this, details)
        body.text = DetailsText.render(this, details)
        findViewById<TextView>(R.id.details_guidance).text = DetailsText.guidance(this, details)
        val apps = details.apps()
        findViewById<Button>(R.id.details_app_info).apply {
            visibility = if (apps.isEmpty()) View.GONE else View.VISIBLE
            setOnClickListener { choose(R.string.details_choose_app, apps) { openAppInfo(apps[it]) } }
        }
        val findings = details.findings()
        findViewById<Button>(R.id.details_report).apply {
            visibility = if (findings.isEmpty()) View.GONE else View.VISIBLE
            setOnClickListener { choose(R.string.details_choose_finding, findings.map { DetailsText.label(this@DetailsActivity, it) }, ::openReport) }
        }
    }

    override fun onResume() {
        super.onResume()
        // A details screen opened above this one released its own result when it closed; this one holds its own again.
        shown?.let { app.details = it }
    }

    override fun onDestroy() {
        choice?.dismiss()
        // Turning the phone recreates the screen, which keeps the result; closing the screen releases the one it holds.
        if (isFinishing && shown != null && app.details === shown) app.details = null
        super.onDestroy()
    }

    /** Asks which one of [items] the user means, and passes the place of the one chosen to [chosen]. */
    private fun choose(@StringRes title: Int, items: List<String>, chosen: (Int) -> Unit) {
        choice?.dismiss()
        choice = AlertDialog.Builder(this)
            .setTitle(title)
            .setItems(items.toTypedArray()) { _, which -> chosen(which) }
            .setOnDismissListener { dialog -> if (choice === dialog) choice = null }
            .show()
    }

    /** Android's own App Info screen for one app, which shows its permissions and lets the user uninstall it. */
    private fun openAppInfo(packageName: String) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))
        try {
            startActivity(intent)
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(this, getString(R.string.details_app_info_missing, packageName), Toast.LENGTH_LONG).show()
        }
    }

    /** The report screen for one finding, named by its place among the findings of the result this screen holds. */
    private fun openReport(finding: Int) {
        startActivity(Intent(this, ReportActivity::class.java).putExtra(ReportActivity.FINDING, finding))
    }
}
