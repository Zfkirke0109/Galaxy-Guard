package com.zfkirke0109.threatscanner.packages

import android.content.Context
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.engine.identity.PackageNames
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.report.Reason

/**
 * Issue 09.5: renders a picked APK's signature check. A valid signature names each current signer by the SHA-256 of
 * its certificate, then any keys a single signer rotated from, oldest first. The name the APK gives is data from the
 * file: it is shown, as plain text, only for a valid signature and only when Android would accept it as a package
 * name, and always with the caution that a name proves nothing.
 */
object ApkText {
    internal fun render(context: Context, check: ApkCheck, space: Space = Space.summary()): String {
        val lines = mutableListOf(context.getString(R.string.apk_heading))
        when (check) {
            is ApkCheck.Inspected -> lines += inspection(context, check.inspection, space)
            ApkCheck.NotCopied -> lines += context.getString(R.string.apk_not_copied)
            ApkCheck.NotKept -> lines += context.getString(R.string.apk_not_kept)
        }
        return lines.joinToString("\n")
    }

    private fun inspection(context: Context, inspection: ApkInspection, space: Space): List<String> = when (inspection) {
        is ApkInspection.Checked -> when (inspection.identity.status) {
            SignerIdentity.Status.VERIFIED -> verified(context, inspection, space)
            SignerIdentity.Status.UNSIGNED -> listOf(context.getString(R.string.apk_unsigned))
            // A single APK is never inconsistent: that is a package whose APKs have different signers.
            SignerIdentity.Status.INVALID, SignerIdentity.Status.INCONSISTENT, null -> listOf(context.getString(R.string.apk_invalid))
        }
        is ApkInspection.NotChecked -> listOf(context.getString(stopped(inspection.reason)))
        ApkInspection.NotAnApk -> error("A file that is not an APK has no signature check")
    }

    private fun verified(context: Context, inspection: ApkInspection.Checked, space: Space): List<String> {
        val identity = inspection.identity
        val signers = identity.current.digests()
        val lines = mutableListOf(context.getString(if (signers.size == 1) R.string.apk_verified_one else R.string.apk_verified_several))
        lines += signers
        if (identity.pastSigners.isNotEmpty()) {
            lines += context.getString(R.string.apk_rotated)
            lines += space.names(context, identity.pastSigners) { it }
        }
        val name = inspection.packageName
        if (name != null) {
            lines += when {
                !PackageNames.isValid(name) -> context.getString(R.string.apk_package_invalid)
                inspection.versionCode == null -> context.getString(R.string.apk_package_unversioned, name)
                else -> context.getString(R.string.apk_package, name, inspection.versionCode)
            }
        }
        lines += context.getString(R.string.apk_not_safe)
        return lines
    }

    private fun stopped(reason: Reason): Int = when (reason) {
        Reason.CANCELLED -> R.string.apk_cancelled
        Reason.TIMED_OUT -> R.string.apk_timed_out
        Reason.OVERSIZE -> R.string.apk_oversize
        Reason.READ_ERROR -> R.string.apk_read_error
        else -> R.string.apk_not_finished
    }
}
