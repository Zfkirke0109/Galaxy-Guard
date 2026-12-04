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
    // Instrumented tests read the two harmless project fixtures from the test APK.
    sourceSets["androidTest"].assets.srcDir(rootProject.file("fixtures"))
}

dependencies {
    implementation(project(":engine"))
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.10.0")
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.10.0")
    implementation("androidx.core:core-ktx:1.17.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
