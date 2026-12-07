package com.zfkirke0109.threatscanner.packages

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.data.GenerationImporter
import com.zfkirke0109.threatscanner.data.Snapshots.canonical
import com.zfkirke0109.threatscanner.data.Snapshots.digest
import com.zfkirke0109.threatscanner.data.Snapshots.generation
import com.zfkirke0109.threatscanner.data.Snapshots.sha256
import com.zfkirke0109.threatscanner.data.Snapshots.source
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity
import com.zfkirke0109.threatscanner.engine.report.PackageReport
import com.zfkirke0109.threatscanner.engine.report.PackageScan
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import java.io.File
import java.nio.file.AccessDeniedException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

/**
 * Issue 08: the installed apps that Android shows this app, each read as its base APK and every split. The "APKs"
 * are harmless project-made text files at the paths the package manager reports; the indicator data is synthetic.
 */
@RunWith(RobolectricTestRunner::class)
class SplitInventoryTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var store: EvidenceStore
    private val seed = DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1)
    private val noRules = RuleSet.parse("""{"format":"ats-rules-v1","revision":1,"rules":[]}""".toByteArray())

    @Before
    fun open() {
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
    }

    @After
    fun close() = store.close()

    @Test
    fun aFindingInASplitNamesThatSplit() {
        val base = file("base.apk", "harmless base unit\n")
        val split = file("split_feature.apk", "harmless feature split\n")
        install(HARMLESS, 7, base.path, "feature" to split.path)
        // The publisher lists the split's digest, and only that.
        GenerationImporter(store).import(generation(2, source("alpha", canonical(sha256("harmless feature split\n")))))

        val report = check().report(HARMLESS)
        assertEquals(Verdict.REVIEW, report.verdict)
        assertEquals(Coverage.COMPLETE, report.coverage)
        assertEquals(7L, report.versionCode)
        assertEquals(DatabaseIdentity("alpha", "rev-alpha", "2026-11-30T00:00:00Z", 1, 2), report.database)
        assertEquals(listOf(null, "feature"), report.units.map { it.split })
        assertEquals(Verdict.NO_KNOWN_MATCH, report.units[0].report.verdict)
        assertEquals(sha256("harmless base unit\n"), report.units[0].report.sha256)
        assertEquals(Verdict.REVIEW, report.units[1].report.verdict)
        assertEquals(sha256("harmless feature split\n"), report.units[1].report.evidence.single().evidenceId)
    }

    @Test
    fun aPackageUpdatedDuringItsReadIsReadOnceMore() {
        val old = file("old.apk", "version one\n")
        val new = file("new.apk", "version two\n")
        install(HARMLESS, 1, old.path, updated = 1_000)
        val opened = mutableListOf<String>()
        val report = check(opener = { path ->
            // The update lands while the old base APK is being read.
            if (path == old.path) install(HARMLESS, 2, new.path, updated = 2_000)
            if (path.startsWith(tmp.root.path)) opened += path
            ApkFiles.open(path)
        }).report(HARMLESS)
        assertEquals(listOf(old.path, new.path), opened)
        assertEquals(Coverage.COMPLETE, report.coverage)
        assertEquals(2L, report.versionCode)
        assertEquals(sha256("version two\n"), report.units.single().report.sha256)
    }

    @Test
    fun aPackageThatKeepsChangingIsReportedAsChanged() {
        val apk = file("base.apk", "harmless base unit\n")
        install(HARMLESS, 1, apk.path, updated = 1_000)
        var updates = 1L
        val report = check(opener = { path ->
            if (path == apk.path) {
                updates++
                install(HARMLESS, updates, apk.path, updated = updates * 1_000)
            }
            ApkFiles.open(path)
        }).report(HARMLESS)
        assertEquals(PackageReport.incomplete(HARMLESS, Reason.CHANGED), report)
        assertEquals(3L, updates)
    }

    @Test
    fun appsThatCannotBeReadClaimNoCoverage() {
        install("org.example.missing", 1, File(tmp.root, "gone.apk").path)
        install("org.example.directory", 1, tmp.newFolder("not-an-apk").path)
        val base = file("partial-base.apk", "harmless base unit\n")
        install("org.example.partial", 1, base.path, "config.arm64_v8a" to File(tmp.root, "gone-split.apk").path)

        val result = check()
        val missing = result.report("org.example.missing")
        assertEquals(Coverage.INCOMPLETE, missing.coverage)
        assertEquals(Reason.UNAVAILABLE, missing.reason)
        assertNull(missing.units.single().report.sha256)
        assertEquals(Reason.READ_ERROR, result.report("org.example.directory").reason)
        val partial = result.report("org.example.partial")
        assertEquals(Coverage.PARTIAL, partial.coverage)
        assertEquals(Verdict.NONE, partial.verdict)
        assertEquals(Reason.UNAVAILABLE, partial.units[1].report.reason)
        assertTrue(result.reports.none { it.packageName.startsWith("org.example.") && it.verdict == Verdict.NO_KNOWN_MATCH })
    }

    @Test
    fun aDeniedReadIsReportedAsDenied() {
        val apk = file("base.apk", "harmless base unit\n")
        install(HARMLESS, 1, apk.path)
        val report = check(opener = { path -> throw ApkFiles.translate(AccessDeniedException(path)) }).report(HARMLESS)
        assertEquals(Reason.ACCESS_DENIED, report.reason)
    }

    @Test
    fun everyAppIsCheckedAgainstTheGenerationActiveAtTheStart() {
        install("org.example.first", 1, file("first.apk", "first\n").path)
        install("org.example.second", 1, file("second.apk", "second\n").path)
        var imported = false
        val result = check(opener = { path ->
            if (!imported) {
                imported = true
                GenerationImporter(store).import(generation(2, source("alpha", canonical(digest(1)))))
            }
            ApkFiles.open(path)
        })
        assertEquals(seed, result.database)
        for (name in listOf("org.example.first", "org.example.second")) {
            assertEquals(name, seed, result.report(name).database)
        }
        assertEquals(2L, store.active()!!.generation)
    }

    @Test
    fun theVisibleAppsAreListedInOrderAndCounted() {
        install("org.example.b", 1, file("b.apk", "b\n").path)
        install("org.example.a", 1, file("a.apk", "a\n").path)
        val source = InstalledArtifactSource(context.packageManager)
        val names = source.visiblePackages()
        assertEquals(names.sorted(), names)
        assertTrue(names.containsAll(listOf("org.example.a", "org.example.b", context.packageName)))
        val result = check()
        assertEquals(names.size, result.scope.visible)
        assertEquals(names, result.reports.map { it.packageName })
        assertEquals(0, result.notChecked)
        assertNull(result.stopped)
    }

    @Test
    fun stoppingKeepsTheAppsAlreadyChecked() {
        install("org.example.a", 1, file("a.apk", "a\n").path)
        install("org.example.b", 1, file("b.apk", "b\n").path)
        val job = InventoryJob()
        val scan = InventoryScan(context, InstalledArtifactSource(context.packageManager), { store }, { noRules }, opener = { path ->
            if (path.endsWith("b.apk")) job.stop(Reason.CANCELLED)
            ApkFiles.open(path)
        })
        val result = scan.run(job)
        assertEquals(Reason.CANCELLED, result.stopped)
        val checked = result.reports.map { it.packageName }
        assertTrue(checked.contains("org.example.a"))
        // The app being read when the check stopped is not reported as checked.
        assertTrue(!checked.contains("org.example.b"))
        assertEquals(result.scope.visible - checked.size, result.notChecked)
    }

    @Test
    fun withoutIndicatorDataNoAppIsChecked() {
        install(HARMLESS, 1, file("base.apk", "harmless base unit\n").path)
        val scan = InventoryScan(context, InstalledArtifactSource(context.packageManager), { error("store failed") }, { noRules })
        val result = scan.run(InventoryJob())
        assertEquals(Reason.DATABASE_UNAVAILABLE, result.stopped)
        assertTrue(result.reports.isEmpty())
        assertNull(result.database)
    }

    @Test
    fun snapshotsCarryTheSplitsInThePlatformOrder() {
        val info = packageInfo(HARMLESS, 3, "/data/app/x/base.apk", "b" to "/data/app/x/split_b.apk", "a" to "/data/app/x/split_a.apk")
        val snapshot = InstalledArtifactSource.snapshotOf(info)!!
        assertEquals(listOf("b", "a"), snapshot.splits.map { it.name })
        assertEquals("/data/app/x/base.apk", snapshot.basePath)
        assertEquals(3L, snapshot.versionCode)
        // A package without a base APK path has nothing to read.
        assertNull(InstalledArtifactSource.snapshotOf(info.apply { applicationInfo!!.sourceDir = null }))
    }

    private fun check(opener: PackageScan.UnitOpener = ApkFiles): InventoryResult =
        InventoryScan(context, InstalledArtifactSource(context.packageManager), { store }, { noRules }, opener = opener).run(InventoryJob())

    private fun InventoryResult.report(name: String): PackageReport = reports.single { it.packageName == name }

    private fun file(name: String, text: String): File = File(tmp.root, name).apply { writeText(text) }

    private fun install(name: String, version: Long, base: String, vararg splits: Pair<String, String>, updated: Long = 1_000) =
        shadowOf(context.packageManager).installPackage(packageInfo(name, version, base, *splits, updated = updated))

    private fun packageInfo(name: String, version: Long, base: String, vararg splits: Pair<String, String>, updated: Long = 1_000) =
        PackageInfo().apply {
            packageName = name
            longVersionCode = version
            lastUpdateTime = updated
            applicationInfo = ApplicationInfo().apply {
                packageName = name
                sourceDir = base
                publicSourceDir = base
                if (splits.isNotEmpty()) {
                    splitNames = splits.map { it.first }.toTypedArray()
                    splitSourceDirs = splits.map { it.second }.toTypedArray()
                    splitPublicSourceDirs = splitSourceDirs
                }
            }
        }

    private companion object {
        const val HARMLESS = "org.example.harmless"
    }
}
