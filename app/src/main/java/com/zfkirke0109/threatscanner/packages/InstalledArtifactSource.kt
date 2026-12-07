package com.zfkirke0109.threatscanner.packages

import android.annotation.SuppressLint
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Build
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.report.PackageScan
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot
import com.zfkirke0109.threatscanner.engine.rules.ManifestSignal

/**
 * Issue 08: the installed packages of this user that Android shows this app. A snapshot records a package's version,
 * last update time, the paths of its base APK and every split and, since issue 09.3, the signers that Android verified
 * when it installed the package, so a check can tell whether the package changed while it was read. Since issue 10.5
 * it also records the permissions the package requests and the manifest signals of the services and receivers it
 * declares, for the project's rules. Names, paths and permissions come from the platform; they are compared and
 * opened, never interpreted. Apps in other profiles or users, such as a work profile or Secure Folder, are never listed.
 */
class InstalledArtifactSource(private val packages: PackageManager) : PackageScan.Packages {
    /** The names of the visible packages, sorted. */
    fun visiblePackages(): List<String> = installed().map { it.packageName }.distinct().sorted()

    override fun snapshot(packageName: String): PackageSnapshot? {
        val info = try {
            // Services and receivers are asked for apart, so that no reply carries every component of a large package.
            packageInfo(packageName, SIGNERS_AND_PERMISSIONS).apply {
                services = packageInfo(packageName, SERVICES).services
                receivers = packageInfo(packageName, RECEIVERS).receivers
            }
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

    private fun packageInfo(name: String, flags: Int): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages.getPackageInfo(name, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            packageInfoBeforeTiramisu(name, flags)
        }

    @SuppressLint("QueryPermissionsNeeded")
    @Suppress("DEPRECATION")
    private fun installedBeforeTiramisu(): List<PackageInfo> = packages.getInstalledPackages(0)

    @Suppress("DEPRECATION")
    private fun packageInfoBeforeTiramisu(name: String, flags: Int): PackageInfo = packages.getPackageInfo(name, flags)

    companion object {
        /** The certificates that Android verified when it installed the package, and the permissions it requests. */
        private const val SIGNERS_AND_PERMISSIONS = PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_PERMISSIONS

        /** The services and receivers that a package declares, disabled ones too: an app can enable its own at any time. */
        private const val SERVICES = PackageManager.GET_SERVICES or PackageManager.MATCH_DISABLED_COMPONENTS
        private const val RECEIVERS = PackageManager.GET_RECEIVERS or PackageManager.MATCH_DISABLED_COMPONENTS

        /**
         * The package as installed, or null when it has no base APK to read. Splits keep the platform's order. A package
         * that requests no permission or declares no service or receiver has none: Android was asked for them.
         */
        fun snapshotOf(info: PackageInfo): PackageSnapshot? {
            val app = info.applicationInfo ?: return null
            val base = app.sourceDir ?: return null
            val names = app.splitNames.orEmpty()
            val paths = app.splitSourceDirs.orEmpty()
            check(names.size == paths.size) { "${info.packageName} lists ${names.size} split names and ${paths.size} split paths" }
            val splits = names.indices.map { PackageSnapshot.Split(names[it], paths[it]) }
            val signals = ManifestSignal.declaredBy(
                info.services.orEmpty().mapNotNull { it.permission },
                info.receivers.orEmpty().mapNotNull { it.permission },
            )
            val permissions = info.requestedPermissions.orEmpty().filterNotNull().toSet()
            return PackageSnapshot(
                info.packageName, info.longVersionCode, info.lastUpdateTime, base, splits, signersOf(info.signingInfo), permissions, signals,
            )
        }

        /**
         * The signers in [info]: every current signer of the package's APKs and, for a single signer, the keys it proved
         * it rotated from, oldest first. Null when Android reported no signer.
         */
        fun signersOf(info: SigningInfo?): SignerIdentity? {
            val current = info?.apkContentsSigners?.takeIf { it.isNotEmpty() } ?: return null
            val set = SignerSet.ofCertificates(current.map { it.toByteArray() })
            // Several signers cannot rotate, and Android reports no history for them.
            if (info.hasMultipleSigners() || set.size() != 1) return SignerIdentity.verified(set, emptyList())
            return SignerIdentity.verified(set, pastSigners(info.signingCertificateHistory, set.digests().single()))
        }

        /**
         * Android lists a rotated signer's history oldest first and the current signer last. A history that does not end
         * there, or names a certificate twice, is left out rather than guessed at.
         */
        private fun pastSigners(history: Array<Signature>?, current: String): List<String> {
            val digests = history.orEmpty().map { SignerSet.ofCertificates(listOf(it.toByteArray())).digests().single() }
            if (digests.size < 2 || digests.last() != current || digests.toSet().size != digests.size) return emptyList()
            return digests.dropLast(1)
        }
    }
}
