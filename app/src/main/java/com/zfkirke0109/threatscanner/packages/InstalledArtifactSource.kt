package com.zfkirke0109.threatscanner.packages

import android.annotation.SuppressLint
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.zfkirke0109.threatscanner.engine.report.PackageScan
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot

/**
 * Issue 08: the installed packages of this user that Android shows this app. A snapshot records a package's version,
 * last update time and the paths of its base APK and every split, so a check can tell whether the package changed
 * while it was read. Names and paths come from the platform; they are compared and opened, never interpreted.
 * Apps in other profiles or users, such as a work profile or Secure Folder, are never listed.
 */
class InstalledArtifactSource(private val packages: PackageManager) : PackageScan.Packages {
    /** The names of the visible packages, sorted. */
    fun visiblePackages(): List<String> = installed().map { it.packageName }.distinct().sorted()

    override fun snapshot(packageName: String): PackageSnapshot? {
        val info = try {
            packageInfo(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
        return snapshotOf(info)
    }

    // From Android 11 the list holds only the apps visible to this one. That limit is intended in the base channel,
    // and InventoryScope reports it with every result; the inventory channel requests QUERY_ALL_PACKAGES.
    @SuppressLint("QueryPermissionsNeeded")
    private fun installed(): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
        } else {
            installedBeforeTiramisu()
        }

    private fun packageInfo(name: String): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages.getPackageInfo(name, PackageManager.PackageInfoFlags.of(0))
        } else {
            packageInfoBeforeTiramisu(name)
        }

    @SuppressLint("QueryPermissionsNeeded")
    @Suppress("DEPRECATION")
    private fun installedBeforeTiramisu(): List<PackageInfo> = packages.getInstalledPackages(0)

    @Suppress("DEPRECATION")
    private fun packageInfoBeforeTiramisu(name: String): PackageInfo = packages.getPackageInfo(name, 0)

    companion object {
        /** The package as installed, or null when it has no base APK to read. Splits keep the platform's order. */
        fun snapshotOf(info: PackageInfo): PackageSnapshot? {
            val app = info.applicationInfo ?: return null
            val base = app.sourceDir ?: return null
            val names = app.splitNames.orEmpty()
            val paths = app.splitSourceDirs.orEmpty()
            check(names.size == paths.size) { "${info.packageName} lists ${names.size} split names and ${paths.size} split paths" }
            val splits = names.indices.map { PackageSnapshot.Split(names[it], paths[it]) }
            return PackageSnapshot(info.packageName, info.longVersionCode, info.lastUpdateTime, base, splits)
        }
    }
}
