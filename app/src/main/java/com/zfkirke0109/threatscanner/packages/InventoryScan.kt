package com.zfkirke0109.threatscanner.packages

import android.content.Context
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.ReaderLookup
import com.zfkirke0109.threatscanner.engine.DigestScanner
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import java.util.function.BooleanSupplier

/** One check of installed apps. It can be stopped once; the first reason stands. */
class InventoryJob {
    @Volatile
    var stopReason: Reason? = null
        private set

    val isStopped: Boolean get() = stopReason != null

    @Synchronized
    fun stop(reason: Reason): Boolean {
        if (stopReason != null) return false
        stopReason = reason
        return true
    }
}

/**
 * What one check of installed apps found. It names packages, so it stays in memory and is never saved.
 *
 * @param reports the packages whose check finished, in the order checked.
 * @param stopped why the check ended before every visible package was reached, if it did.
 * @param database the generation every package was checked against.
 * @param rules the revision of the project's rule set every package was checked against, or null if there was none.
 */
data class InventoryResult(
    val scope: InventoryScope,
    val reports: List<PackageReport>,
    val stopped: Reason?,
    val database: DatabaseIdentity?,
    val rules: Long?,
) {
    /** Visible packages that the check did not reach. */
    val notChecked: Int get() = scope.visible - reports.size
}

/**
 * Issue 08: checks every visible installed package with [PackageScan], all against the generation that was active
 * when the check started. A package that was being read when the check stopped is not reported as checked. Issue
 * 10.5: every package is checked against the project's [rules] too, at the time the check started; without them an
 * APK has no verdict, so no app is read.
 */
class InventoryScan(
    private val context: Context,
    private val source: InstalledArtifactSource,
    private val store: () -> EvidenceStore,
    private val rules: () -> RuleSet,
    private val opener: PackageScan.UnitOpener = ApkFiles,
    private val maxBytes: Long = DigestScanner.MAX_BYTES,
) {
    fun run(job: InventoryJob, progress: (checked: Int, total: Int) -> Unit = { _, _ -> }): InventoryResult {
        val names = source.visiblePackages()
        val scope = InventoryScope.of(context, names.size)
        val noData = InventoryResult(scope, emptyList(), Reason.DATABASE_UNAVAILABLE, null, null)
        val ruleSet = try {
            rules()
        } catch (_: Exception) {
            return noData
        }
        val reader = try {
            store().pin()
        } catch (_: RuntimeException) {
            return noData
        }
        reader.use {
            val lookup = ReaderLookup(reader)
            val database = try {
                lookup.database
            } catch (_: RuntimeException) {
                return noData
            }
            val stopped = BooleanSupplier { job.isStopped }
            val now = System.currentTimeMillis()
            val reports = ArrayList<PackageReport>(names.size)
            progress(0, names.size)
            for (name in names) {
                if (job.isStopped) break
                val report = PackageScan.run(name, source, opener, lookup, ruleSet, now, stopped, maxBytes)
                if (report.reason == Reason.CANCELLED) break
                reports += report
                progress(reports.size, names.size)
            }
            return InventoryResult(scope, reports, job.stopReason, database, ruleSet.revision)
        }
    }
}
