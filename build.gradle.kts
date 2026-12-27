import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.shadow)
    alias(libs.plugins.spotless)
}

repositories {
    mavenCentral()
}

dependencies {
    // Burp provides the Montoya API at runtime.
    compileOnly(libs.montoya.api)

    implementation(libs.coroutines.swing)
    implementation(libs.swagger.parser) {
        // Swagger Core 2 already provides the javax.validation classes used by the Swagger 2 converter.
        exclude(group = "javax.validation", module = "validation-api")
    }
    implementation(libs.swagger.core)
    implementation(libs.swagger.models)
    // Keep Swagger's SLF4J output off stderr. The extension reports parser results through Montoya.
    runtimeOnly(libs.slf4j.nop)
    implementation(libs.jackson.databind)
    implementation(libs.uri.template)
    implementation(libs.guava)
    implementation(libs.commons.csv)
    // Bundle the native file chooser and Extras components. Burp owns the look and feel.
    implementation(libs.flatlaf.core)
    implementation(libs.flatlaf.extras)
    implementation(libs.miglayout.swing)
    implementation(libs.ikonli.swing)
    implementation(libs.ikonli.feather)
    implementation(libs.jsvg)
}

// Keep the published JVM version, bytecode and available JDK APIs aligned on newer JDKs.
val burpJvm = JvmTarget.JVM_21

java {
    targetCompatibility = JavaVersion.toVersion(burpJvm.target)
}

kotlin {
    compilerOptions {
        jvmTarget = burpJvm
        freeCompilerArgs.add("-Xjdk-release=${burpJvm.target}")
    }
}

spotless {
    kotlin {
        ktlint(libs.versions.ktlint.get())
    }
    kotlinGradle {
        target("*.gradle.kts")
        ktlint(libs.versions.ktlint.get())
    }
}

tasks.shadowJar {
    // Let Shadow merge Kotlin metadata, service providers and dependency notices.
    val notices =
        listOf(
            "META-INF/LICENSE",
            "META-INF/NOTICE",
            "META-INF/LICENSE.txt",
            "META-INF/NOTICE.txt",
            "META-INF/LICENSE.md",
            "META-INF/NOTICE.md",
        )
    filesMatching(notices + listOf("META-INF/services/**", "META-INF/*.kotlin_module")) {
        duplicatesStrategy = DuplicatesStrategy.INCLUDE
    }
    mergeServiceFiles()
    notices.forEach { append(it) }
}
