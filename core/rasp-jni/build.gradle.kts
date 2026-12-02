plugins {
    id("com.android.library")
    `maven-publish`
}

android {
    namespace = "com.apparmorx.core.rasp.jni"
    compileSdk = 37
    ndkVersion = "29.0.14206865"

    externalNativeBuild {
        cmake {
            path = file("../rasp/src/androidNativeCpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    defaultConfig {
        minSdk = 24
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

val localCandidateRepoPath = providers.gradleProperty("apparmorx.candidateRepository").orNull

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                artifactId = "core-rasp-jni"
                pom {
                    licenses {
                        license {
                            name.set("The Apache License, Version 2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        }
                    }
                    name.set("AppArmorX Core RASP JNI")
                    description.set("Native Android C++ syscall RASP engine for AppArmorX v2")
                    url.set("https://apparmorx.com")
                    developers {
                        developer {
                            name.set("Shushant Tiwari")
                            organization.set("AppArmorX")
                            organizationUrl.set("https://apparmorx.com")
                        }
                    }
                }
            }
        }
        if (localCandidateRepoPath != null) {
            repositories {
                maven {
                    name = "candidate"
                    url = uri(file(localCandidateRepoPath))
                }
            }
        }
    }
}
