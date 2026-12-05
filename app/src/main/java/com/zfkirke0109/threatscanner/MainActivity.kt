package com.zfkirke0109.threatscanner

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

class MainActivity : ComponentActivity() {
    private val model: ScanViewModel by viewModels()
    private val updatesModel: UpdatesViewModel by viewModels()
    private val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.scan(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        val root = findViewById<View>(R.id.root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        val pick = findViewById<Button>(R.id.pick)
        val cancel = findViewById<Button>(R.id.cancel)
        val status = findViewById<TextView>(R.id.status)
        pick.setOnClickListener { picker.launch(arrayOf("*/*")) }
        cancel.setOnClickListener { model.cancel() }
        model.state.observe(this) { current ->
            val busy = current == ScreenState.Busy
            status.text = ReportText.render(this, current)
            pick.isEnabled = !busy
            cancel.visibility = if (busy) View.VISIBLE else View.GONE
        }
        showUpdates()
    }

    override fun onStart() {
        super.onStart()
        // The 72-hour warning depends on the time, so look again whenever the screen returns.
        updatesModel.refresh()
    }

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
