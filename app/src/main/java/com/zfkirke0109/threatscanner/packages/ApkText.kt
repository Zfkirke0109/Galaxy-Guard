package com.zfkirke0109.threatscanner.packages

import android.content.Context
import com.zfkirke0109.threatscanner.R
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.report.Reason

/**
 * Issue 09.5: renders a picked APK's signature check. A valid signature names each current signer by the SHA-256 of
 * its certificate, then any keys a single signer rotated from, oldest first. The name the APK gives is data from the
 * file: it is shown, as plain text, only for a valid signature and only when Android would accept it as a package
 * name, and always with the caution that a name proves nothing.
 */
object ApkText {
    fun render(context: Context, check: ApkCheck): String {
        val lines = mutableListOf(context.getString(R.string.apk_heading))
        when (check) {
            is ApkCheck.Inspected -> lines += inspection(context, check.inspection)
            ApkCheck.NotCopied -> lines += context.getString(R.string.apk_not_copied)
            ApkCheck.NotKept -> lines += context.getString(R.string.apk_not_kept)
        }
        return lines.joinToString("\n")
    }

    private fun inspection(context: Context, inspection: ApkInspection): List<String> = when (inspection) {
        is ApkInspection.Checked -> when (inspection.identity.status) {
            SignerIdentity.Status.VERIFIED -> verified(context, inspection)
            SignerIdentity.Status.UNSIGNED -> listOf(context.getString(R.string.apk_unsigned))
            // A single APK is never inconsistent: that is a package whose APKs have different signers.
            SignerIdentity.Status.INVALID, SignerIdentity.Status.INCONSISTENT, null -> listOf(context.getString(R.string.apk_invalid))
        }
        is ApkInspection.NotChecked -> listOf(context.getString(stopped(inspection.reason)))
        ApkInspection.NotAnApk -> error("A file that is not an APK has no signature check")
    }

    private fun verified(context: Context, inspection: ApkInspection.Checked): List<String> {
        val identity = inspection.identity
        val signers = identity.current.digests()
        val lines = mutableListOf(context.getString(if (signers.size == 1) R.string.apk_verified_one else R.string.apk_verified_several))
        lines += signers
        if (identity.pastSigners.isNotEmpty()) {
            lines += context.getString(R.string.apk_rotated)
            lines += identity.pastSigners
        }
        val name = inspection.packageName
        if (name != null) {
            lines += when {
                !isPackageName(name) -> context.getString(R.string.apk_package_invalid)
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

    /**
     * Whether Android would accept [name] as an app's package name: AOSP's `FrameworkParsingPackageUtils.validateName`
     * with a separator and a valid file name required, as for a package. Segments of ASCII letters, digits and
     * underscores, each starting with a letter; at least one dot; at most 223 characters; not "." or "..".
     */
    internal fun isPackageName(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_PACKAGE_NAME || name == "." || name == "..") return false
        var separator = false
        var front = true
        for (c in name) {
            when {
                c in 'a'..'z' || c in 'A'..'Z' -> front = false
                !front && (c in '0'..'9' || c == '_') -> Unit
                c == '.' -> {
                    separator = true
                    front = true
                }
                else -> return false
            }
        }
        return separator
    }

    private const val MAX_PACKAGE_NAME = 223
}
