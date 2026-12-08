package com.zfkirke0109.threatscanner.details

import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.ThreatScannerApp
import com.zfkirke0109.threatscanner.padForSystemBars

/**
 * Issue 11.3: the preview of a false-positive report about one finding. The screen shows exactly the text that Share
 * hands to Android's share sheet, as plain text and nothing else; the app sends nothing itself and keeps no copy. Names
 * are off until the user switches them on. The finding is read by its place among the findings of the result held in
 * memory; without that result the screen says the report was not kept. Saved state holds only the switch.
 */
class ReportActivity : ComponentActivity() {
    private lateinit var names: Switch

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_report)
        padForSystemBars(findViewById(R.id.report_root))
        names = findViewById(R.id.report_names)
        val note = findViewById<View>(R.id.report_names_note)
        val intro = findViewById<TextView>(R.id.report_intro)
        val preview = findViewById<TextView>(R.id.report_preview)
        val share = findViewById<Button>(R.id.report_share)
        val details = (application as ThreatScannerApp).details
        val finding = details?.findings()?.getOrNull(intent.getIntExtra(FINDING, -1))
        if (details == null || finding == null) {
            intro.setText(R.string.report_not_kept)
            for (view in listOf(names, note, preview, share)) view.visibility = View.GONE
            return
        }
        intro.setText(R.string.report_intro)
        val offered = FalsePositiveReport.hasNames(finding)
        names.visibility = if (offered) View.VISIBLE else View.GONE
        note.visibility = names.visibility
        names.isChecked = offered && savedInstanceState?.getBoolean(NAMES) == true
        val version = version()
        val render = { FalsePositiveReport.text(this, details, finding, names.isChecked, version.versionName.orEmpty(), version.longVersionCode) }
        preview.text = render()
        names.setOnCheckedChangeListener { _, _ -> preview.text = render() }
        share.setOnClickListener {
            // Exactly the text shown, as plain text: no file, no address, and nothing else.
            val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, preview.text.toString())
            startActivity(Intent.createChooser(send, getString(R.string.report_share_title)))
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(NAMES, names.isChecked)
    }

    /** This app's own version, which the report names. */
    private fun version(): PackageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
    } else {
        @Suppress("DEPRECATION")
        packageManager.getPackageInfo(packageName, 0)
    }

    companion object {
        /** The finding's place in [Details.findings]. */
        const val FINDING = "com.zfkirke0109.threatscanner.details.FINDING"

        /** Whether names are switched on: the only state the screen saves. */
        private const val NAMES = "names"
    }
}
