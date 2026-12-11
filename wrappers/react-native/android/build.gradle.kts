plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.apparmorx.reactnative"
    compileSdk = 37

    defaultConfig {
        minSdk = 24
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

val apparmorxSdkVersion = (findProperty("apparmorx.sdkVersion") as String?) ?: "2.0.0"

dependencies {
    implementation("com.facebook.react:react-android")
    implementation("com.apparmorx:sdk:$apparmorxSdkVersion")
}
