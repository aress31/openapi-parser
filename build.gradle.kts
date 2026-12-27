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
    implementation(libs.swagger.parser)
    implementation(libs.swagger.models)
    implementation(libs.commons.csv)
    // Bundle the native file chooser and Extras components. Burp owns the look and feel.
    implementation(libs.flatlaf.core)
    implementation(libs.flatlaf.extras)
    implementation(libs.ikonli.swing)
    implementation(libs.ikonli.feather)
    implementation(libs.jsvg)
}

// Keep both bytecode and JDK API usage compatible with Burp when building on JDK 25.
java {
    targetCompatibility = JavaVersion.VERSION_21
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_21
        freeCompilerArgs.add("-Xjdk-release=21")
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
