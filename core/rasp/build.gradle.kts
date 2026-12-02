import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

plugins {
    id("apparmorx.kmp.library")
}

kotlin {
    android {
        namespace = "com.apparmorx.core.rasp"
    }

    targets.withType(KotlinNativeTarget::class.java).configureEach {
        if (konanTarget.family.isAppleFamily) {
            compilations.getByName("main").cinterops.create("darwin_rasp") {
                packageName("com.apparmorx.rasp.nativeinterop")
                definitionFile.set(file("src/nativeInterop/cinterop/darwin_rasp.def"))
            }
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":core:model"))
            implementation(project(":core:policy"))
        }

        androidMain.dependencies {
            implementation(project(":core:rasp-jni"))
        }
    }
}
