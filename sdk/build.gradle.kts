plugins {
    id("apparmorx.kmp.library")
}

kotlin {
    android {
        namespace = "com.apparmorx.sdk"
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":core:model"))
            api(project(":core:policy"))
            api(project(":core:telemetry"))
            api(project(":core:pinning"))
            api(project(":core:pinning-ktor"))
            api(project(":core:vault"))
            api(project(":core:rasp"))
            api(project(":core:attest"))
            api(project(":core:attest-ktor"))
            api(libs.kotlinx.coroutines.core)
        }

        commonTest.dependencies {
            implementation(libs.ktor.client.mock)
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
