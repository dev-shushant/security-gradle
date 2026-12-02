import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework

plugins {
    id("org.jetbrains.kotlin.multiplatform")
}

kotlin {
    explicitApi()
    applyDefaultHierarchyTemplate()

    val xcf = XCFramework("AppArmorXCore")

    listOf(
        iosArm64(),
        iosSimulatorArm64(),
    ).forEach { target ->
        target.binaries.framework {
            baseName = "AppArmorXCore"
            isStatic = true
            export(project(":core:model"))
            export(project(":core:policy"))
            export(project(":core:telemetry"))
            export(project(":core:pinning"))
            export(project(":core:vault"))
            export(project(":core:rasp"))
            export(project(":core:attest"))
            export(project(":sdk"))
            xcf.add(this)
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":core:model"))
            api(project(":core:policy"))
            api(project(":core:telemetry"))
            api(project(":core:pinning"))
            api(project(":core:vault"))
            api(project(":core:rasp"))
            api(project(":core:attest"))
            api(project(":sdk"))
        }

        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}
