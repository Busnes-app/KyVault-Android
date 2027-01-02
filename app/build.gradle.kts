import com.android.build.api.artifact.SingleArtifact

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// Every exported component can be reached by any app on the phone. The merged manifest must export exactly these;
// checkExportedComponents<Variant> fails on anything else.
val allowedExportedComponents = setOf(
    "org.kysecurity.vault.app.MainActivity",
    "org.kysecurity.vault.app.CallbackActivity", // the verified web address a Krotri sign-in ends at
    "org.kysecurity.vault.app.FillService", // only the system may bind it: BIND_AUTOFILL_SERVICE
    "org.kysecurity.vault.app.PasskeyService", // only the system may bind it: BIND_CREDENTIAL_PROVIDER_SERVICE
    // By a library; callers need the platform's DUMP permission.
    "androidx.profileinstaller.ProfileInstallReceiver",
)

fun signingValue(env: String): String? =
    providers.environmentVariable(env).orNull?.takeIf(String::isNotBlank)
        ?: providers.gradleProperty(env).orNull?.takeIf(String::isNotBlank)

val signingMaterial: Map<String, String>? = run {
    val store = signingValue("KYVAULT_KEYSTORE")
    val storePassword = signingValue("KYVAULT_STORE_PASSWORD")
    val alias = signingValue("KYVAULT_KEY_ALIAS")
    val keyPassword = signingValue("KYVAULT_KEY_PASSWORD")
    if (store != null && storePassword != null && alias != null && keyPassword != null) {
        mapOf("storeFile" to store, "storePassword" to storePassword, "keyAlias" to alias, "keyPassword" to keyPassword)
    } else null
}

android {
    namespace = "org.kysecurity.vault.app"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        // The suffix stays until the owner decides that this app takes the place of the earlier one.
        applicationId = "org.kysecurity.vault"
        applicationIdSuffix = ".dev"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
        buildConfigField("boolean", "IS_STAGING", "false")
        manifestPlaceholders["callbackHost"] = "vault.krotri.app"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // F-Droid rejects the block Google encrypts; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    signingConfigs {
        signingMaterial?.let { material ->
            create("release") {
                storeFile = file(material.getValue("storeFile"))
                storePassword = material.getValue("storePassword")
                keyAlias = material.getValue("keyAlias")
                keyPassword = material.getValue("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            // For screenshots only: ./gradlew :app:assembleDebug -PallowScreenshots=true
            val allowed = providers.gradleProperty("allowScreenshots").orNull == "true"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", allowed.toString())
            // Resources that make a debug build trust the test server's certificate; see scripts/test-server.sh.
            providers.gradleProperty("testServer").orNull?.let { sourceSets.getByName("debug").res.srcDir(rootProject.file(it)) }
        }
        create("staging") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".staging"
            // Signed by hand with the certificate that the staging servers know.
            signingConfig = null
            matchingFallbacks += "debug"
            buildConfigField("boolean", "IS_STAGING", "true")
            manifestPlaceholders["callbackHost"] = "vault.staging.krotri.app"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (signingMaterial != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        ignoreTestSources = true
        // Versions are raised together with their checksums, not whenever a new one appears.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
        // Asks for a library of Google's that apps need to look for passkeys on Android 13. This one only answers, from 14 on.
        disable += "CredentialDependency"
        fatal += listOf("ExportedService", "ExportedReceiver", "ExportedContentProvider", "AllowBackup", "UnsafeIntentLaunch")
    }

    packaging { resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "org/bouncycastle/pqc/**/*.properties") }

    testOptions { unitTests.all { it.useJUnitPlatform() } }
}

kotlin { compilerOptions { allWarningsAsErrors.set(true) } }

dependencies {
    implementation(project(":kit"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.kotlinx.coroutines.android)

    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.androidx.test.uiautomator)
    // Lint has its own classpath, which the floors in the root project do not reach.
    constraints { libs.bundles.build.tool.floors.get().forEach { add("androidLintTool", it) } }
}

extra["shippedConfiguration"] = "releaseRuntimeClasspath"
apply(from = rootProject.file("gradle/licences.gradle.kts"))

androidComponents.onVariants { variant ->
    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    val allowed = allowedExportedComponents
    val isStaging = variant.buildType == "staging"
    val expectedHost = if (isStaging) "vault.staging.krotri.app" else "vault.krotri.app"
    val expectedPackage = "org.kysecurity.vault.dev" + if (isStaging) ".staging" else ""
    val gate = tasks.register("checkExportedComponents${variant.name.replaceFirstChar { it.uppercase() }}") {
        group = "verification"
        description = "Fails if the app exports a component that is not listed, or has another name or web address."
        inputs.file(mergedManifest).withPropertyName("mergedManifest")
        doLast {
            val ns = "http://schemas.android.com/apk/res/android"
            val root = javax.xml.parsers.DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
                .newDocumentBuilder().parse(mergedManifest.get().asFile).documentElement
            fun all(tag: String) = root.getElementsByTagName(tag).let { list ->
                (0 until list.length).map { list.item(it) as org.w3c.dom.Element }
            }
            fun org.w3c.dom.Element.value(name: String) = getAttributeNS(ns, name)
            val exported = listOf("activity", "activity-alias", "service", "receiver", "provider").flatMap(::all)
                .filter { it.value("exported") == "true" }.map { it.value("name") }.toSortedSet()
            val problems = listOfNotNull(
                "package ${root.getAttribute("package")}".takeIf { root.getAttribute("package") != expectedPackage },
                "exported ${exported - allowed}, missing ${allowed - exported}".takeIf { exported != allowed },
                all("provider").flatMap { it.value("authorities").split(";") }.filterNot { it.startsWith("$expectedPackage.") }
                    .takeIf { it.isNotEmpty() }?.let { "foreign authorities $it" },
                all("data").map { it.value("host") }.filter { it.isNotEmpty() }.toSet()
                    .takeIf { it != setOf(expectedHost) }?.let { "web addresses $it" },
            )
            if (problems.isNotEmpty()) throw GradleException("The manifest is not as expected: $problems")
        }
    }
    tasks.named("check") { dependsOn(gate) }
}
