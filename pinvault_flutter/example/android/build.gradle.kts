// PINVAULT_LOCAL_MAVEN=<dir>: take io.github.umutcansu:pinvault from a local Maven
// repository instead of Maven Central — the core of this checkout, published with
//   ./gradlew -I sample-client-rn/android/pinvault-local.init.gradle :pinvault:publishToMavenLocal -Dmaven.repo.local=<dir>
// (the counterpart of sample-client-rn's pinvault.localPath). Unset: Maven Central.
val pinvaultLocalMaven: String? = System.getenv("PINVAULT_LOCAL_MAVEN")?.takeIf { it.isNotBlank() }

allprojects {
    repositories {
        if (pinvaultLocalMaven != null) {
            exclusiveContent {
                forRepository { maven { name = "pinvaultLocal"; url = uri(pinvaultLocalMaven) } }
                filter { includeGroup("io.github.umutcansu") }
            }
        }
        google()
        mavenCentral()
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    project.evaluationDependsOn(":app")
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
