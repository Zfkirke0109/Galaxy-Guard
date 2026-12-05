plugins { id("com.android.application") }

android {
    namespace = "com.zfkirke0109.threatscanner"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.zfkirke0109.threatscanner"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-dev"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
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
    // Robolectric JVM tests read the bundled seed through the merged assets and use Android's SQLite.
    testOptions.unitTests.isIncludeAndroidResources = true
}

dependencies {
    implementation(project(":engine"))
    implementation(project(":update"))
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.10.0")
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.10.0")
    implementation("androidx.core:core-ktx:1.17.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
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
}
