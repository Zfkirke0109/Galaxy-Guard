import java.net.URI
import java.net.URISyntaxException
import javax.inject.Inject

plugins { id("com.android.application") }

android {
    namespace = "com.zfkirke0109.threatscanner"
    compileSdk = 37
    // Cross-builds native/tuf-bridge (see tufBridgeAndroid below).
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.zfkirke0109.threatscanner"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-dev"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    // Issue 08.3: two distribution channels with one application ID. The base channel, the default, sees only the
    // apps that package visibility shows it. The inventory channel adds QUERY_ALL_PACKAGES in
    // src/inventory/AndroidManifest.xml; Google Play allows it for antivirus apps after a Permissions Declaration Form.
    flavorDimensions += "channel"
    productFlavors {
        create("base") {
            dimension = "channel"
            isDefault = true
        }
        create("inventory") {
            dimension = "channel"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].assets.srcDir(rootProject.file("seed"))
    // The app imports generation 1 from catalog.json and the canonical list it names. The v1 SQLite seed stays a
    // host-tool and test input, and provenance.json a publisher record.
    androidResources.ignoreAssetsPatterns += listOf("indicators.sqlite", "provenance.json")
    // Instrumented tests read the two harmless project fixtures from the test APK.
    sourceSets["androidTest"].assets.srcDir(rootProject.file("fixtures"))
    // Issue 13.3: the performance harness, its statistics and its harmless data, checked by the debug build's JVM tests
    // and run by the instrumented tests. It reads through the debug-only FixtureProvider, so release builds leave it out.
    sourceSets["testDebug"].kotlin.srcDir("src/sharedTest/java")
    sourceSets["androidTest"].kotlin.srcDir("src/sharedTest/java")
    // Robolectric JVM tests read the bundled seed through the merged assets and use Android's SQLite.
    testOptions.unitTests.isIncludeAndroidResources = true
    // libtuf_bridge.so is stripped by cargo and checked as built; packaging it unchanged keeps those checks valid.
    packaging.jniLibs.keepDebugSymbols += "**/libtuf_bridge.so"
}

dependencies {
    implementation(project(":engine"))
    implementation(project(":update"))
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.10.0")
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.10.0")
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.work:work-runtime:2.12.0")
    // Issue 09: verifies the signatures of APK files the user picks, as Android would for each platform checked.
    implementation("com.android.tools.build:apksig:9.5.3")
    testImplementation("junit:junit:4.13.2")
    testImplementation("androidx.work:work-testing:2.12.0")
    testImplementation("org.robolectric:robolectric:4.18.1")
    // Issue 09: self-signed certificates for disposable test keys. Robolectric already brings bcprov 1.86.
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.86")
    // Issue 13.2: Google's Accessibility Test Framework checks each screen on the JVM. Test-only: nothing of it ships.
    testImplementation("com.google.android.apps.common.testing.accessibility.framework:accessibility-test-framework:4.1.1")
    constraints {
        // ATF 4.1.1 asks for protobuf-javalite 3.19.1 and jsoup 1.15.1, which have published advisories (OSV,
        // 2026-12-08). The JVM tests take the fixed releases instead.
        testImplementation("com.google.protobuf:protobuf-javalite:3.25.9") {
            because("CVE-2022-3171, CVE-2022-3510 and CVE-2024-7254 are fixed in 3.25.5 and later")
        }
        testImplementation("org.jsoup:jsoup:1.24.1") {
            because("CVE-2022-36033, CVE-2026-71497 and CVE-2026-75140 are fixed in 1.23.2 and later")
        }
    }
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}

// Issue 14.1: the platform jar that Robolectric runs the JVM tests on, Android 17's in Robolectric 4.18.1. Left to
// itself, Robolectric downloads it outside Gradle. As a dependency it is locked and checked like every other file.
val robolectricAndroid = configurations.create("robolectricAndroid") {
    isCanBeConsumed = false
    isTransitive = false
}
dependencies { robolectricAndroid("org.robolectric:android-all-instrumented:17-robolectric-16653203-i7") }

/** Gives Robolectric the locked platform jar, and keeps it from downloading one. */
abstract class RobolectricAndroid : CommandLineArgumentProvider {
    @get:Classpath
    abstract val android: ConfigurableFileCollection

    override fun asArguments() = listOf("-Drobolectric.offline=true", "-Drobolectric.dependency.dir=" + android.singleFile.parent)
}

// Robolectric runs the JVM tests on the Android 17 platform jar, which is Java 21 bytecode (class file version 65).
// The build keeps its own JDK; only the test JVM needs 21.
val testLauncher = extensions.getByType<JavaToolchainService>().launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }

// The update tests run the host build of native/tuf-bridge, made by :update, against the signed feed fixtures.
val tufBridge = rootProject.layout.projectDirectory.file("native/tuf-bridge/target/release/" + System.mapLibraryName("tuf_bridge"))
val feedFixtures = rootProject.layout.projectDirectory.dir("publisher/release/feed-fixtures")
tasks.withType<Test>().configureEach {
    javaLauncher.set(testLauncher)
    dependsOn(":update:cargoBuildHost")
    inputs.file(tufBridge)
    inputs.dir(feedFixtures)
    jvmArgumentProviders.add(CommandLineArgumentProvider { listOf("-Dtuf.bridge.library=" + tufBridge.asFile.absolutePath) })
    jvmArgumentProviders.add(objects.newInstance<RobolectricAndroid>().apply { android.from(robolectricAndroid) })
    // Issue 14.6: tools/withdrawal_drill.py runs the client's half of the drill on a feed that it has just signed.
    providers.gradleProperty("withdrawalDrill").orNull?.let { systemProperty("withdrawal.drill", it) }
}

// Issue 08.3: with flavors, AGP names these tasks per channel. Each name below runs its task for every channel, so
// the commands in the docs, in CI and in prompts/Claude_Master_Prompt.md keep their meaning.
val channels = android.productFlavors.map { flavor -> flavor.name.replaceFirstChar(Char::uppercaseChar) }
mapOf(
    "testDebugUnitTest" to "test%sDebugUnitTest",
    "lintDebug" to "lint%sDebug",
    "assembleDebugAndroidTest" to "assemble%sDebugAndroidTest",
    "connectedDebugAndroidTest" to "connected%sDebugAndroidTest",
).forEach { (name, perChannel) ->
    tasks.register(name) {
        group = if (name.startsWith("assemble")) "build" else "verification"
        description = "Runs " + channels.joinToString(" and ") { perChannel.format(it) } + "."
        dependsOn(channels.map { perChannel.format(it) })
    }
}
// Both channels install the same application ID, so their device tests take turns.
tasks.named { it == "connectedInventoryDebugAndroidTest" }.configureEach { mustRunAfter("connectedBaseDebugAndroidTest") }

/**
 * Issue 06: the TUF bridge for each Android ABI, cross-built with the pinned NDK for the app's minSdk. Build paths
 * are replaced so that any checkout and cargo home give the same bytes, and the build fails unless every LOAD
 * segment suits 16 KiB pages. Building with -PtufBridge=off leaves it out; the app then has no update path.
 */
abstract class TufBridgeAndroid @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Internal
    abstract val crate: DirectoryProperty

    @get:Internal
    abstract val ndk: DirectoryProperty

    @get:Input
    abstract val ndkVersion: Property<String>

    @get:Input
    abstract val minSdk: Property<Int>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val alignmentCheck: RegularFileProperty

    @get:OutputDirectory
    abstract val jniLibs: DirectoryProperty

    @TaskAction
    fun build() {
        val crateDir = crate.get().asFile
        val os = System.getProperty("os.name").lowercase()
        val host = when {
            os.startsWith("linux") -> "linux-x86_64"
            os.startsWith("mac") -> "darwin-x86_64"
            else -> throw GradleException("Cross-building the TUF bridge needs a Linux or macOS host; build with -PtufBridge=off")
        }
        val bin = ndk.get().asFile.resolve("toolchains/llvm/prebuilt/$host/bin")
        val cargoHome = System.getenv("CARGO_HOME") ?: File(System.getProperty("user.home"), ".cargo").path
        val env = mutableMapOf("RUSTFLAGS" to "--remap-path-prefix=$cargoHome=/cargo --remap-path-prefix=${crateDir.path}=/tuf-bridge")
        for (triple in ABIS.keys) {
            val key = triple.replace('-', '_')
            val clang = bin.resolve("$triple${minSdk.get()}-clang").path
            env["CC_$key"] = clang
            env["AR_$key"] = bin.resolve("llvm-ar").path
            env["CFLAGS_$key"] = "-ffile-prefix-map=$cargoHome=/cargo"
            env["CARGO_TARGET_${key.uppercase()}_LINKER"] = clang
        }
        exec.exec {
            workingDir = crateDir
            environment(env)
            commandLine(listOf("cargo", "build", "--release", "--locked") + ABIS.keys.flatMap { listOf("--target", it) })
        }
        val out = jniLibs.get().asFile
        out.deleteRecursively()
        val libraries = ABIS.map { (triple, abi) ->
            crateDir.resolve("target/$triple/release/libtuf_bridge.so").copyTo(out.resolve("$abi/libtuf_bridge.so"))
        }
        exec.exec { commandLine(listOf("python3", alignmentCheck.get().asFile.path) + libraries.map { it.path }) }
    }

    companion object {
        /** Rust target to Android ABI. 32-bit ABIs are not built; docs/Update_Client_Decision.md records why. */
        val ABIS = mapOf("aarch64-linux-android" to "arm64-v8a", "x86_64-linux-android" to "x86_64")
    }
}

if (providers.gradleProperty("tufBridge").orNull != "off") {
    val crate = rootProject.layout.projectDirectory.dir("native/tuf-bridge")
    val tufBridgeAndroid = tasks.register<TufBridgeAndroid>("tufBridgeAndroid") {
        description = "Cross-builds the TUF bridge for each packaged ABI and checks its page alignment."
        this.crate.set(crate)
        sources.from(crate.file("Cargo.toml"), crate.file("Cargo.lock"), crate.file("rust-toolchain.toml"), crate.file("build.rs"), crate.dir("src"))
        ndk.set(androidComponents.sdkComponents.ndkDirectory)
        ndkVersion.set(android.ndkVersion)
        minSdk.set(android.defaultConfig.minSdk!!)
        alignmentCheck.set(rootProject.layout.projectDirectory.file("tools/check_elf_alignment.py"))
        jniLibs.set(layout.buildDirectory.dir("generated/tufBridge/jniLibs"))
    }
    androidComponents.onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(tufBridgeAndroid, TufBridgeAndroid::jniLibs)
    }
}

/**
 * Files of the repository that the app's assets hold unchanged: the project's rule set (issue 10.4), where BundledRules
 * reads it and which the engine's tests and tools/check_rules.py check, and the third-party licenses and the privacy
 * policy (issue 14.3), which NoticesActivity shows.
 */
abstract class RepositoryAssets : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val ruleSet: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val notices: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val privacyPolicy: RegularFileProperty

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun write() {
        val out = assets.get().asFile
        out.deleteRecursively()
        ruleSet.get().asFile.copyTo(out.resolve("rules/rules.json"))
        notices.get().asFile.copyTo(out.resolve("notices/NOTICES.txt"))
        privacyPolicy.get().asFile.copyTo(out.resolve("notices/PRIVACY.txt"))
    }
}

val repositoryAssets = tasks.register<RepositoryAssets>("repositoryAssets") {
    description = "Adds the project's rule set, the third-party licenses and the privacy policy to the app's assets."
    ruleSet.set(rootProject.file("rules/rules.json"))
    notices.set(rootProject.file("third_party/NOTICES.txt"))
    privacyPolicy.set(rootProject.file("docs/Privacy_Policy.md"))
    assets.set(layout.buildDirectory.dir("generated/repository/assets"))
}
androidComponents.onVariants { variant ->
    variant.sources.assets?.addGeneratedSourceDirectory(repositoryAssets, RepositoryAssets::assets)
}

/**
 * Issue 07: the update path. The properties updateRepository, an https directory URL, and updateRoot, a root.json, put
 * update/repository.txt and update/root.json in the app's assets, where UpdateConfig reads them. Without both, the
 * app has no update path and scans with the bundled data. The production host and root keys are the maintainer's, and a
 * release names them in gradle.properties (docs/Release_Checklist.md). A debug build takes them only from Gradle's
 * command line, because the repository's own tests run on debug builds, and without an update path.
 */
abstract class UpdateConfigAssets : DefaultTask() {
    @get:Input
    abstract val repository: Property<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val root: RegularFileProperty

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun write() {
        val rootFile = root.get().asFile
        val signed = (groovy.json.JsonSlurper().parse(rootFile) as? Map<*, *>)?.get("signed") as? Map<*, *>
        if (signed?.get("_type") != "root") throw GradleException("updateRoot must be a TUF root.json: $rootFile")
        val out = assets.get().asFile
        out.deleteRecursively()
        val dir = out.resolve("update").apply { mkdirs() }
        rootFile.copyTo(dir.resolve("root.json"))
        dir.resolve("repository.txt").writeText(repository.get() + "\n")
    }
}

val updateRepository = providers.gradleProperty("updateRepository").orNull
val updateRoot = providers.gradleProperty("updateRoot").orNull
if (updateRepository != null || updateRoot != null) {
    if (updateRepository == null || updateRoot == null) {
        throw GradleException("An update path needs both updateRepository and updateRoot")
    }
    if (providers.gradleProperty("tufBridge").orNull == "off") {
        throw GradleException("An update path needs the TUF bridge: remove -PtufBridge=off")
    }
    // The same rule as UpdateConfig, which checks again at run time.
    val url = try { URI(updateRepository) } catch (e: URISyntaxException) { null }
    if (url == null || url.scheme != "https" || url.host.isNullOrEmpty() || url.rawUserInfo != null ||
        url.rawQuery != null || url.rawFragment != null || !url.rawPath.orEmpty().endsWith("/")
    ) {
        throw GradleException("updateRepository must be an https URL that ends in /, without credentials, query or fragment")
    }
    val updateConfigAssets = tasks.register<UpdateConfigAssets>("updateConfigAssets") {
        description = "Adds the update repository and the root it trusts first to the app's assets."
        repository.set(updateRepository)
        root.set(File(updateRoot).let { if (it.isAbsolute) it else rootProject.file(updateRoot) })
        assets.set(layout.buildDirectory.dir("generated/updateConfig/assets"))
    }
    val onCommandLine = "updateRepository" in gradle.startParameter.projectProperties
    androidComponents.onVariants { variant ->
        if (variant.buildType == "release" || onCommandLine) {
            variant.sources.assets?.addGeneratedSourceDirectory(updateConfigAssets, UpdateConfigAssets::assets)
        }
    }
}
