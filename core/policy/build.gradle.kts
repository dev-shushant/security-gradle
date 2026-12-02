plugins {
    id("apparmorx.kmp.library")
}

kotlin {
    android {
        namespace = "com.apparmorx.core.policy"
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":core:model"))
        }
    }
}
