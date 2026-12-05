package com.zfkirke0109.threatscanner.packages

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.robolectric.annotation.ClassName
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowApplicationPackageManager

/**
 * Issue 09.3: like Android, the package manager returns a package's signers only to a caller that asks for
 * `GET_SIGNING_CERTIFICATES`. Robolectric's own package manager returns them whatever the flags, so without this
 * shadow no JVM test could tell whether the app asks.
 */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
class SignersOnRequest : ShadowApplicationPackageManager() {
    @Implementation
    override fun getPackageInfo(packageName: String, flags: Int): PackageInfo? =
        asked(super.getPackageInfo(packageName, flags), flags.toLong())

    @Implementation(minSdk = Build.VERSION_CODES.TIRAMISU)
    override fun getPackageInfo(packageName: String, @ClassName("android.content.pm.PackageManager\$PackageInfoFlags") flags: Any): PackageInfo? =
        asked(super.getPackageInfo(packageName, flags), (flags as PackageManager.PackageInfoFlags).value)

    private fun asked(info: PackageInfo?, flags: Long): PackageInfo? = info?.apply {
        if (flags and PackageManager.GET_SIGNING_CERTIFICATES.toLong() == 0L) signingInfo = null
    }
}
