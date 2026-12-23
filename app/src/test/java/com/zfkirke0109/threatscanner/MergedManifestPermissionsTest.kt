package com.zfkirke0109.threatscanner

import android.content.Intent
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * What the app asks for and exposes, read from the merged manifest so that library additions count. The
 * permission list is the allowlist in docs/Execution_Plan.md (section 6): the base channel with updates, plus what
 * [ChannelPermissions] adds for the channel under test. The test runs once per channel, on the debug build. The release
 * build, which exports one component fewer, has no unit tests in this version of the Android Gradle plugin.
 */
@RunWith(RobolectricTestRunner::class)
class MergedManifestPermissionsTest {
    private val context get() = RuntimeEnvironment.getApplication()

    @Test
    fun theAppRequestsOnlyTheAllowlistedPermissions() {
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
        assertEquals(
            sortedSetOf(
                // androidx.core: a signature-level permission for its own non-exported receivers.
                "${context.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
                // The update client downloads signed data.
                "android.permission.INTERNET",
                // WorkManager: network constraints, its own wake locks and rescheduling after a reboot. Its
                // foreground service and FOREGROUND_SERVICE are removed: no worker runs in the foreground.
                "android.permission.ACCESS_NETWORK_STATE",
                "android.permission.WAKE_LOCK",
                "android.permission.RECEIVE_BOOT_COMPLETED",
            ) + ChannelPermissions.added,
            info.requestedPermissions.orEmpty().toSortedSet(),
        )
    }

    /**
     * Other apps reach nothing but the launcher. Every other exported component requires a permission that only
     * the system or the shell holds: JobScheduler's binding permission, DUMP or, in a debug build, MANAGE_DOCUMENTS.
     * A provider must require the same permission to write as to read.
     */
    @Test
    fun everyExportedComponentIsTheLauncherOrSystemOnly() {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or PackageManager.MATCH_DISABLED_COMPONENTS
        val info = context.packageManager.getPackageInfo(context.packageName, flags)
        val components: List<ComponentInfo> = info.activities.orEmpty().toList() + info.services.orEmpty() +
            info.receivers.orEmpty() + info.providers.orEmpty()
        val exported = components.filter { it.exported }.associate { component ->
            val permission = when (component) {
                is android.content.pm.ServiceInfo -> component.permission
                is android.content.pm.ActivityInfo -> component.permission
                is android.content.pm.ProviderInfo -> component.readPermission.takeIf { it == component.writePermission }
                    ?: "read ${component.readPermission}, write ${component.writePermission}"
                else -> null
            }
            component.name to permission
        }
        assertEquals(
            mapOf(
                MainActivity::class.java.name to null,
                "androidx.work.impl.background.systemjob.SystemJobService" to "android.permission.BIND_JOB_SERVICE",
                "androidx.work.impl.diagnostics.DiagnosticsReceiver" to "android.permission.DUMP",
                "androidx.profileinstaller.ProfileInstallReceiver" to "android.permission.DUMP",
                // Debug builds only: the documents provider of the instrumented folder tests (issue 13.4). Android
                // requires it to be exported and to require MANAGE_DOCUMENTS, which only the system's own documents UI
                // holds.
                "com.zfkirke0109.threatscanner.FixtureTreeProvider" to "android.permission.MANAGE_DOCUMENTS",
            ),
            exported,
        )
        // The exported activity is the launcher entry point.
        val launcher = context.packageManager.getLaunchIntentForPackage(context.packageName)
        assertEquals(MainActivity::class.java.name, launcher?.component?.className)
        assertEquals(Intent.ACTION_MAIN, launcher?.action)
    }

    @Test
    fun noForegroundServiceIsDeclared() {
        val info = context.packageManager.getPackageInfo(
            context.packageName, PackageManager.GET_SERVICES or PackageManager.MATCH_DISABLED_COMPONENTS,
        )
        assertEquals(
            listOf("androidx.room.MultiInstanceInvalidationService", "androidx.work.impl.background.systemjob.SystemJobService"),
            info.services.orEmpty().map { it.name }.sorted(),
        )
    }
}
