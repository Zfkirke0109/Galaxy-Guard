// Issue 14.1: every configuration is locked to exact versions (the gradle.lockfile files), and every file Gradle
// downloads is checked against a digest (gradle/verification-metadata.xml). A new or changed dependency therefore fails
// the build until both are written again; docs/Android_and_Release.md says how.
buildscript {
    configurations.classpath {
        resolutionStrategy.activateDependencyLocking()
    }
}

plugins {
    id("com.android.application") version "9.3.0" apply false
}

allprojects {
    dependencyLocking {
        lockAllConfigurations()
        lockMode.set(LockMode.STRICT)
    }
}
