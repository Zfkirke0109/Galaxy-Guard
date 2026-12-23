package com.zfkirke0109.threatscanner.details

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.padForSystemBars

/**
 * Issue 14.3: the third-party licenses or the privacy policy, as the build packs them from the repository. Each is a
 * long text, so every paragraph is a row of a list: Android lays out only the rows in view, and a screen reader moves by
 * paragraph and by heading.
 */
class NoticesActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_notices)
        padForSystemBars(findViewById(android.R.id.content)) // The list has a padding of its own.
        val privacy = intent.getBooleanExtra(PRIVACY, false)
        setTitle(if (privacy) R.string.privacy_policy else R.string.licenses)
        val text = assets.open(if (privacy) "notices/PRIVACY.txt" else "notices/NOTICES.txt").bufferedReader().use { it.readText() }
        findViewById<ListView>(R.id.notices).adapter = Paragraphs(this, text.trim('\n').split(Regex("\n\n+")))
    }

    companion object {
        /** Whether to show the privacy policy; otherwise the screen shows the third-party licenses. */
        const val PRIVACY = "com.zfkirke0109.threatscanner.details.PRIVACY"
    }
}

/** A row for each paragraph. "# " before it makes it the title, and "## " a heading. */
private class Paragraphs(context: Context, paragraphs: List<String>) : ArrayAdapter<String>(context, 0, paragraphs) {
    private val text = View.AccessibilityDelegate()

    // No row can be chosen, so the arrow keys scroll the text.
    override fun areAllItemsEnabled() = false

    override fun isEnabled(position: Int) = false

    override fun getViewTypeCount() = ROWS.size

    override fun getItemViewType(position: Int) = getItem(position)!!.takeWhile { it == '#' }.length

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val marks = getItemViewType(position)
        val row = convertView ?: LayoutInflater.from(context).inflate(ROWS[marks], parent, false)
        (row as TextView).text = getItem(position)!!.let { if (marks == 0) it else it.drop(marks + 1) }
        // Up to Android 12, the list tells a screen reader that a row which cannot be chosen is disabled, unless it has a
        // delegate, and it takes the delegate from every row that it uses again.
        row.accessibilityDelegate = text
        return row
    }

    private companion object {
        /** The row for a paragraph, by the number of "#" before it. */
        val ROWS = intArrayOf(R.layout.notices_text, R.layout.notices_title, R.layout.notices_heading)
    }
}
