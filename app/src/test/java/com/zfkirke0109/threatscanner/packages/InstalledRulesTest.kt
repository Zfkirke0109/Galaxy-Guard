package com.zfkirke0109.threatscanner.packages

import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.ServiceInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import com.zfkirke0109.threatscanner.data.BundledSeed
import com.zfkirke0109.threatscanner.data.EvidenceStore
import com.zfkirke0109.threatscanner.engine.identity.SignerSet
import com.zfkirke0109.threatscanner.engine.report.Coverage
import com.zfkirke0109.threatscanner.engine.report.Reason
import com.zfkirke0109.threatscanner.engine.report.Verdict
import com.zfkirke0109.threatscanner.engine.rules.ManifestSignal
import com.zfkirke0109.threatscanner.engine.rules.RuleSet
import com.zfkirke0109.threatscanner.packages.TestApks.PACKAGE
import java.io.File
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
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowSigningInfo

/**
 * Issue 10.5: installed apps are checked against the project's rules. A snapshot carries the permissions a package
 * requests and the manifest signals of every service and receiver it declares, disabled or not, as Android reports
 * them. The package's base APK is decided as the release Android verified, with those facts. [PackageInfoOnRequest]
 * returns each, as Android does, only to a caller that asks for it. The "APKs" are harmless text files, the
 * certificate is a disposable test certificate and the rules are synthetic.
 */
@RunWith(RobolectricTestRunner::class)
@Config(shadows = [PackageInfoOnRequest::class])
class InstalledRulesTest {
    @get:Rule val tmp = TemporaryFolder()

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var store: EvidenceStore

    @Before
    fun open() {
        store = EvidenceStore.open(context, File(tmp.root, "evidence.db"))
        BundledSeed.install(context, store)
    }

    @After
    fun close() = store.close()

    private fun rule(id: String, kind: String, category: String, match: String, expires: String? = null) =
        """{"id":"$id","version":1,"kind":"$kind","category":"$category","explanation":"A synthetic $kind rule.",""" +
            """"source":"lab","group":"lab",""" + (expires?.let { """"expires":"$it",""" } ?: "") + """"match":$match}"""

    /** A release of the harmless package signed by key A, a permission, a manifest signal, and a permission rule that has expired. */
    private val rules: RuleSet by lazy {
        RuleSet.parse(
            listOf(
                rule("release-rule", "release", "malware", """{"package":"$PACKAGE","signers":["$SIGNER"],"min_version":7,"max_version":7}"""),
                rule("permission-rule", "permission", "surveillance-associated", """{"permission":"$SMS"}"""),
                rule("manifest-rule", "manifest", "surveillance-associated", """{"signal":"accessibility-service"}"""),
                rule("expired-rule", "permission", "pua", """{"permission":"$SMS"}""", expires = "2020-01-01"),
            ).joinToString(",", """{"format":"ats-rules-v1","revision":9,"rules":[""", "]}").toByteArray(),
        )
    }

    private fun install(
        permissions: Array<String>? = arrayOf(SMS, "android.permission.INTERNET"),
        services: Array<ServiceInfo>? = arrayOf(service(ACCESSIBILITY, enabled = false), service(null)),
        receivers: Array<ActivityInfo>? = arrayOf(receiver(DEVICE_ADMIN, enabled = false)),
    ) = shadowOf(context.packageManager).installPackage(
        PackageInfo().apply {
            packageName = PACKAGE
            longVersionCode = 7
            lastUpdateTime = 1_000
            applicationInfo = ApplicationInfo().apply {
                packageName = PACKAGE
                sourceDir = File(tmp.root, "base.apk").apply { writeText("harmless base unit\n") }.path
                publicSourceDir = sourceDir
            }
            signingInfo = SigningInfo().also { info ->
                Shadow.extract<ShadowSigningInfo>(info).setSignatures(arrayOf(Signature(A.certificate.encoded)))
            }
            requestedPermissions = permissions
            this.services = services
            this.receivers = receivers
        },
    )

    private fun service(permission: String?, enabled: Boolean = true) = ServiceInfo().apply {
        packageName = PACKAGE
        name = "$PACKAGE.Service${permission.hashCode()}"
        this.permission = permission
        this.enabled = enabled
    }

    private fun receiver(permission: String?, enabled: Boolean = true) = ActivityInfo().apply {
        packageName = PACKAGE
        name = "$PACKAGE.Receiver"
        this.permission = permission
        this.enabled = enabled
    }

    private fun snapshot() = InstalledArtifactSource(context.packageManager).snapshot(PACKAGE)!!

    @Test
    fun aSnapshotHoldsWhatThePackageRequestsAndDeclares() {
        install()
        val snapshot = snapshot()
        assertEquals(setOf(SMS, "android.permission.INTERNET"), snapshot.permissions)
        // The accessibility service and the device admin receiver are disabled: they are still declared, and the app
        // can enable them at any time.
        assertEquals(setOf(ManifestSignal.ACCESSIBILITY_SERVICE, ManifestSignal.DEVICE_ADMIN), snapshot.signals)
    }

    @Test
    fun aPackageThatRequestsAndDeclaresNothingHasThatRead() {
        install(permissions = null, services = null, receivers = null)
        val snapshot = snapshot()
        assertEquals("read, and none", emptySet<String>(), snapshot.permissions)
        assertEquals("read, and none", emptySet<ManifestSignal>(), snapshot.signals)
    }

    @Test
    fun installedAppsAreCheckedAgainstTheRules() {
        install()
        val result = check { rules }
        assertEquals("the rule set's revision", 9L, result.rules)
        val report = result.reports.single { it.packageName == PACKAGE }
        val base = report.units.single().report
        assertEquals(
            "the verified release, a requested permission and a declared component; not the expired rule",
            listOf("release-rule:v1", "permission-rule:v1", "manifest-rule:v1"),
            base.evidence.map { it.evidenceId },
        )
        assertEquals(Verdict.REVIEW, report.verdict)
        assertEquals(9L, base.rules)
        val read = result.reports.flatMap { r -> r.units.filter { it.report.coverage == Coverage.COMPLETE } }
        assertTrue("every APK read is checked against the same rules", read.isNotEmpty() && read.all { it.report.rules == 9L })
    }

    @Test
    fun withoutTheRulesNoAppIsChecked() {
        install()
        val result = check { error("rules failed") }
        assertEquals(Reason.DATABASE_UNAVAILABLE, result.stopped)
        assertTrue(result.reports.isEmpty())
        assertNull(result.rules)
    }

    private fun check(rules: () -> RuleSet): InventoryResult =
        InventoryScan(context, InstalledArtifactSource(context.packageManager), { store }, rules).run(InventoryJob())

    private companion object {
        val A = TestApks.key("Harmless test key A")
        val SIGNER: String = SignerSet.ofCertificates(listOf(A.certificate.encoded)).digests().single()
        const val SMS = "android.permission.READ_SMS"
        const val ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        const val DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    }
}
