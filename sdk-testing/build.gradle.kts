plugins {
    id("apparmorx.kmp.library")
}

kotlin {
    android {
        namespace = "com.apparmorx.sdk.testing"
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":sdk"))
            api(libs.kotlinx.coroutines.core)
        }

        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
