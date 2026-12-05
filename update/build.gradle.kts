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
    inputs.files(crate.file("Cargo.toml"), crate.file("Cargo.lock"))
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
