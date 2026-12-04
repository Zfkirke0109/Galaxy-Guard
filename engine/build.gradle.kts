plugins { `java-library` }

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

val engineSelfTest by tasks.registering(JavaExec::class) {
    dependsOn(tasks.testClasses)
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("com.zfkirke0109.threatscanner.engine.EngineSelfTest")
}
// Engine tests are dependency-free main() suites so tools/verify.py can compile them with javac alone.
// Gradle 9 fails a JUnit task that finds no tests, so the empty JUnit task is disabled explicitly.
tasks.named<Test>("test") { enabled = false }
tasks.check { dependsOn(engineSelfTest) }
