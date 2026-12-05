package com.zfkirke0109.threatscanner.packages

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/**
 * What a check of installed apps can cover. From Android 11, apps that target it see only some other apps unless they
 * hold QUERY_ALL_PACKAGES, which only the inventory channel requests; before Android 11 every app of the user is
 * visible. Apps in other profiles or users are never in scope.
 *
 * @param visible how many packages Android listed for this check.
 * @param allApps whether that list is every app installed for this user.
 */
data class InventoryScope(val visible: Int, val allApps: Boolean) {
    companion object {
        const val QUERY_ALL_PACKAGES = "android.permission.QUERY_ALL_PACKAGES"

        fun allAppsVisible(sdkInt: Int, queryAllPackages: Boolean): Boolean = sdkInt < Build.VERSION_CODES.R || queryAllPackages

        /** Whether this build, on this phone, sees every app installed for its user. */
        fun allAppsVisible(context: Context): Boolean =
            allAppsVisible(Build.VERSION.SDK_INT, context.checkSelfPermission(QUERY_ALL_PACKAGES) == PackageManager.PERMISSION_GRANTED)

        fun of(context: Context, visible: Int): InventoryScope = InventoryScope(visible, allAppsVisible(context))
    }
}
