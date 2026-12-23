plugins { `java-library` }

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

// The JVM tests load the host build of native/tuf-bridge and run publisher/release/vectors through it.
val crate = rootProject.layout.projectDirectory.dir("native/tuf-bridge")
val hostLibrary = crate.file("target/release/" + System.mapLibraryName("tuf_bridge"))
val vectors = rootProject.layout.projectDirectory.dir("publisher/release/vectors")

val cargoBuildHost by tasks.registering(Exec::class) {
    description = "Builds the host tuf-bridge library with the locked dependency set."
    workingDir = crate.asFile
    commandLine("cargo", "build", "--release", "--locked")
    inputs.files(crate.file("Cargo.toml"), crate.file("Cargo.lock"), crate.file("rust-toolchain.toml"), crate.file("build.rs"))
    inputs.dir(crate.dir("src"))
    outputs.file(hostLibrary)
}

tasks.test {
    useJUnit()
    dependsOn(cargoBuildHost)
    inputs.file(hostLibrary)
    inputs.dir(vectors)
    val classpath = sourceSets.test.get().runtimeClasspath
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "-Dtuf.bridge.library=" + hostLibrary.asFile.absolutePath,
            "-Dtuf.vectors=" + vectors.asFile.absolutePath,
            "-Dtuf.test.classpath=" + classpath.asPath,
        )
    })
}

// The upstream TUF conformance suite (github.com/theupdateframework/tuf-conformance) runs against the bridge
// through ConformanceClient. This writes its entry point and the expected-failures list beside it:
//   pytest <suite>/tuf_conformance --entrypoint update/build/conformance/tuf-bridge-client
val conformanceClient by tasks.registering {
    description = "Writes the tuf-conformance entry point for the tough bridge."
    dependsOn(cargoBuildHost, tasks.testClasses)
    val classpath = sourceSets.test.get().runtimeClasspath
    val java = tasks.test.flatMap { it.javaLauncher }.map { it.executablePath.asFile.absolutePath }
    val library = hostLibrary.asFile.absolutePath
    val xfails = layout.projectDirectory.file("conformance/tuf-bridge-client.xfails")
    val out = layout.buildDirectory.dir("conformance")
    inputs.file(xfails)
    inputs.files(classpath)
    outputs.dir(out)
    doLast {
        val dir = out.get().asFile
        dir.mkdirs()
        val script = File(dir, "tuf-bridge-client")
        script.writeText(
            "#!/bin/sh\n" +
                "exec '${java.get()}' -cp '${classpath.asPath}' '-Dtuf.bridge.library=$library' " +
                "com.zfkirke0109.threatscanner.update.ConformanceClient \"\$@\"\n"
        )
        script.setExecutable(true)
        xfails.asFile.copyTo(File(dir, "tuf-bridge-client.xfails"), overwrite = true)
    }
}
