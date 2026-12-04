package com.zfkirke0109.threatscanner

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : ComponentActivity() {
    private val model: ScanViewModel by viewModels()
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
    }
}
