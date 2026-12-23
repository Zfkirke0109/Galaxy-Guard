package com.zfkirke0109.threatscanner.packages

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit

/**
 * Whether the user accepted the notice shown before a check of installed apps. Google Play regards the list of
 * installed apps as personal and sensitive user data, and an app that holds QUERY_ALL_PACKAGES must show a prominent
 * disclosure and have the user's consent before it reads that list. Both channels ask. Only the accepted notice's
 * version is kept, in app-private preferences that leave the phone neither by backup nor by device transfer.
 *
 * @param notice the version of the notice on screen. Raise [NOTICE] when its meaning changes, so that users are
 *   asked again.
 */
class InventoryConsent(private val prefs: SharedPreferences, private val notice: Int = NOTICE) {
    val given: Boolean get() = prefs.getInt(ACCEPTED, 0) == notice

    fun give() {
        prefs.edit { putInt(ACCEPTED, notice) }
    }

    companion object {
        /** Since issue 14.8 the notice also names the time of each app's last update; the one before (issue 10.5) did not. */
        const val NOTICE = 3
        private const val PREFERENCES = "inventory"
        private const val ACCEPTED = "notice_accepted"

        fun of(context: Context): InventoryConsent = InventoryConsent(context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE))
    }
}
