package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.identity.PackageNames
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity
import com.zfkirke0109.threatscanner.engine.policy.Release
import com.zfkirke0109.threatscanner.engine.policy.Subject
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DocumentScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.ScanReport
import com.zfkirke0109.threatscanner.engine.rules.Facts
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import java.io.File

/** What checking one picked file found: its scan and, for an APK, its signature check. */
data class DocumentResult(val report: ScanReport, val apk: ApkCheck? = null)

/** A picked APK's signature check. */
sealed interface ApkCheck {
    /** The check read the private copy whose bytes the scan's digest describes. */
    data class Inspected(val inspection: ApkInspection) : ApkCheck {
        init {
            require(inspection != ApkInspection.NotAnApk) { "A file that is not an APK has no signature check" }
        }
    }

    /** The file starts like an APK, but there was no room for the private copy, or writing it failed. */
    data object NotCopied : ApkCheck

    /** The screen was restored after the process died. Its saved state keeps no detail of the check. */
    data object NotKept : ApkCheck
}

/**
 * Issue 09.5: checks one picked file. The scan hashes the file while [ApkStaging] copies it, so the signature check
 * reads the same bytes as the digest, from storage no other app can write. The signature is checked only after a
 * complete scan of a file that starts like an APK, and the copy is deleted whatever happens. Issue 10.4: the file is
 * checked against the project's [rules] too; without them it has no verdict, so it is not read at all. Issue 10.5: an
 * APK whose signature verified is decided again as the release it declares.
 */
object PickedFile {
    fun check(
        opener: DocumentScan.Opener,
        lookup: DocumentScan.Lookup,
        rules: () -> RuleSet,
        cancelled: () -> Boolean,
        maxBytes: Long,
        staging: ApkStaging,
        inspect: (File, () -> Boolean) -> ApkInspection,
    ): DocumentResult {
        val ruleSet = try {
            rules()
        } catch (_: Exception) {
            return DocumentResult(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, 0, null))
        }
        return check(opener, lookup, ruleSet, cancelled, maxBytes, staging, inspect)
    }

    private fun check(
        opener: DocumentScan.Opener,
        lookup: DocumentScan.Lookup,
        rules: RuleSet,
        cancelled: () -> Boolean,
        maxBytes: Long,
        staging: ApkStaging,
        inspect: (File, () -> Boolean) -> ApkInspection,
    ): DocumentResult = staging.begin().use { copy ->
        val read = DocumentScan.read({ opener.open()?.let(copy::tee) }, lookup, cancelled, maxBytes)
        read.stopped?.let { return DocumentResult(it) }
        val now = System.currentTimeMillis()
        val report = read.decide(Facts.of(Subject.file(read.sha256)), rules, now)
        if (report.coverage != Coverage.COMPLETE || !copy.isZip) return DocumentResult(report)
        val file = copy.file() ?: return DocumentResult(report, ApkCheck.NotCopied)
        when (val inspection = inspect(file, cancelled)) {
            ApkInspection.NotAnApk -> DocumentResult(report)
            else -> DocumentResult(release(inspection)?.let { read.decide(Facts.of(Subject.apk(read.sha256, it)), rules, now) } ?: report,
                ApkCheck.Inspected(inspection))
        }
    }

    /**
     * Issue 10.5: the release a picked APK declares, when its signature verified: its package name, its exact current
     * signers and its version code, all of which that signature covers. An APK that is not verified, or declares no
     * valid name or no version, is only a file to the rules. Its permissions and manifest are not read here.
     */
    private fun release(inspection: ApkInspection): Release? {
        if (inspection !is ApkInspection.Checked || inspection.identity.status != SignerIdentity.Status.VERIFIED) return null
        val name = inspection.packageName ?: return null
        val version = inspection.versionCode ?: return null
        return if (PackageNames.isValid(name)) Release(name, inspection.identity.current, version) else null
    }

    /**
     * The time the signature check gets: its own budget, but never past [deadline], so that it ends before the scan
     * times out and never costs the scan its verdict. Times are [System.nanoTime] values.
     */
    fun budget(deadline: Long, now: Long): Long = minOf(ApkIdentityInspector.DEFAULT_BUDGET_NANOS, deadline - now)
}
