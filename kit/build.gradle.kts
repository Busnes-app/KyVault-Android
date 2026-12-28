// Encryption, the item model, the server API and the session. Plain Kotlin without Android, so all of it is tested on
// the build machine.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
}

kotlin {
    compilerOptions { allWarningsAsErrors.set(true) }
}

tasks.compileKotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_11)
        // Newer library calls would compile here and then fail on Android 12.
        freeCompilerArgs.add("-Xjdk-release=11")
    }
}

// JUnit needs 17. Only the tests, which never reach a phone.
tasks.compileTestKotlin { compilerOptions.jvmTarget.set(JvmTarget.JVM_17) }
tasks.compileTestJava {
    sourceCompatibility = "17"
    targetCompatibility = "17"
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

dependencies {
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.okhttp)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    maxHeapSize = "1g"
    // ServerTests ask a running server, so what they found before says nothing.
    val asksServer = providers.environmentVariable("VAULT_TEST_SERVER").isPresent
    inputs.property("asksServer", asksServer)
    outputs.upToDateWhen { !asksServer }
    outputs.doNotCacheIf("asks a running server") { asksServer }
    testLogging { exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

extra["shippedConfiguration"] = "runtimeClasspath"
apply(from = rootProject.file("gradle/licences.gradle.kts"))
