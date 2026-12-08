plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.roborazzi)
}

// The Rust workspace lives one level above the Gradle project.
val workspaceDir: File = rootProject.projectDir.parentFile

// ABI name → Rust target triple. 32-bit targets are not supported.
val daemonAbis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "x86_64" to "x86_64-linux-android",
)
val daemonJniLibs = layout.buildDirectory.dir("daemon/jniLibs")

// The app carries the same version as the daemon inside it: the one in the
// workspace's Cargo.toml, which is also what a release is named after.
val workspaceVersion: String = workspaceDir.resolve("Cargo.toml").readText()
    .substringAfter("[workspace.package]")
    .let { Regex("""(?m)^version\s*=\s*"([^"]+)"""").find(it) }
    ?.groupValues?.get(1)
    ?: error("no version in [workspace.package] of Cargo.toml")

// 1.2.3 → 1002003, so every later version has a larger code.
fun versionCodeOf(version: String): Int {
    val (major, minor, patch) = version.substringBefore('-').split('.').map(String::toInt)
    return major * 1_000_000 + minor * 1_000 + patch
}

android {
    namespace = "io.github.sahuseyro.droiddbg"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "io.github.sahuseyro.droiddbg"
        minSdk = 26
        targetSdk = 35
        versionCode = versionCodeOf(workspaceVersion)
        versionName = workspaceVersion
        ndk { abiFilters += daemonAbis.keys }
    }

    // The release key never enters the repository: CI writes it from a
    // secret and passes its location and passwords in the environment.
    // Without them, release builds come out unsigned.
    val keystore = System.getenv("DROIDDBG_KEYSTORE")?.let(::File)?.takeIf { it.isFile }
    if (keystore != null) {
        signingConfigs.create("release") {
            storeFile = keystore
            storePassword = System.getenv("DROIDDBG_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("DROIDDBG_KEY_ALIAS")
            keyPassword = System.getenv("DROIDDBG_KEY_PASSWORD")
        }
    }

    buildTypes {
        release {
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { compose = true }

    // The daemon ships as lib/<abi>/libdroiddbgd.so so the installer
    // extracts it to nativeLibraryDir, the one app-owned place Android
    // allows executing from.
    packaging { jniLibs { useLegacyPackaging = true } }
    sourceSets["main"].jniLibs.srcDir(daemonJniLibs)

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { test ->
                // The client tests talk to a real daemon built for the host.
                test.systemProperty("droiddbg.daemon", File(workspaceDir, "target/debug/droiddbgd").path)
                test.systemProperty("robolectric.graphicsMode", "NATIVE")
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

val buildDaemon by tasks.registering(Exec::class) {
    description = "Cross-compiles droiddbgd for every packaged ABI (needs cargo-ndk)."
    workingDir = workspaceDir
    environment("ANDROID_NDK_HOME", android.ndkDirectory.absolutePath)
    commandLine(
        listOf("cargo", "ndk") +
            daemonAbis.keys.flatMap { listOf("-t", it) } +
            listOf("--platform", "26", "build", "--release", "-p", "droiddbgd"),
    )
    inputs.dir(File(workspaceDir, "crates"))
    inputs.files(File(workspaceDir, "Cargo.toml"), File(workspaceDir, "Cargo.lock"))
    outputs.files(daemonAbis.values.map { File(workspaceDir, "target/$it/release/droiddbgd") })
}

val packageDaemon by tasks.registering(Sync::class) {
    description = "Stages the daemon binaries as JNI libraries."
    dependsOn(buildDaemon)
    into(daemonJniLibs)
    daemonAbis.forEach { (abi, triple) ->
        from(File(workspaceDir, "target/$triple/release/droiddbgd")) {
            into(abi)
            rename { "libdroiddbgd.so" }
        }
    }
}

tasks.named("preBuild") { dependsOn(packageDaemon) }

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    debugImplementation(libs.compose.ui.tooling)
    debugImplementation(libs.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.robolectric)
    testImplementation(libs.roborazzi)
    testImplementation(libs.roborazzi.compose)
    testImplementation(libs.roborazzi.junit.rule)
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.compose.ui.test.junit4)
}
