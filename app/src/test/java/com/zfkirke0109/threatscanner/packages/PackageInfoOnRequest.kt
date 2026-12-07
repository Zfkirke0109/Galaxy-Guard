package com.zfkirke0109.threatscanner.packages

import android.content.pm.ComponentInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.robolectric.annotation.ClassName
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowApplicationPackageManager

/**
 * Like Android, the package manager returns a package's signers only to a caller that asks for
 * `GET_SIGNING_CERTIFICATES` (issue 09.3), the permissions it requests only with `GET_PERMISSIONS`, its services and
 * receivers only with `GET_SERVICES` and `GET_RECEIVERS`, and disabled ones among them only with
 * `MATCH_DISABLED_COMPONENTS` (issue 10.5). Robolectric's own package manager returns signers and permissions whatever
 * the flags, so without this shadow no JVM test could tell whether the app asks. It changes only the copy it returns.
 */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class PackageInfoOnRequest : ShadowApplicationPackageManager() {
    @Implementation
    override fun getPackageInfo(packageName: String, flags: Int): PackageInfo? =
        asked(super.getPackageInfo(packageName, flags), flags.toLong())

    @Implementation(minSdk = Build.VERSION_CODES.TIRAMISU)
    override fun getPackageInfo(packageName: String, @ClassName("android.content.pm.PackageManager\$PackageInfoFlags") flags: Any): PackageInfo? =
        asked(super.getPackageInfo(packageName, flags), (flags as PackageManager.PackageInfoFlags).value)

    private fun asked(info: PackageInfo?, flags: Long): PackageInfo? = info?.apply {
        fun has(flag: Int) = flags and flag.toLong() != 0L
        if (!has(PackageManager.GET_SIGNING_CERTIFICATES)) signingInfo = null
        if (!has(PackageManager.GET_PERMISSIONS)) requestedPermissions = null
        services = if (has(PackageManager.GET_SERVICES)) enabled(services, flags) else null
        receivers = if (has(PackageManager.GET_RECEIVERS)) enabled(receivers, flags) else null
    }

    private inline fun <reified T : ComponentInfo> enabled(components: Array<T>?, flags: Long): Array<T>? =
        if (flags and PackageManager.MATCH_DISABLED_COMPONENTS.toLong() != 0L) components else components?.filter { it.enabled }?.toTypedArray()
}
