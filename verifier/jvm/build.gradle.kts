plugins {
    id("org.jetbrains.kotlin.jvm")
    `maven-publish`
}

kotlin {
    explicitApi()
    jvmToolchain(17)
}

java {
    withSourcesJar()
}

dependencies {
    api(project(":core:attest"))
    api(project(":core:policy"))
    api(project(":core:telemetry"))
    api(libs.kotlinx.coroutines.core)

    testImplementation(kotlin("test"))
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(project(":sdk"))
    testImplementation(libs.ktor.client.okhttp)
}

val localCandidateRepoPath = providers.gradleProperty("apparmorx.candidateRepository").orNull

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "verifier-jvm"
            pom {
                licenses {
                    license {
                        name.set("The Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                name.set("AppArmorX JVM Verifier")
                description.set("Open-source JVM server verifier for Play Integrity, Key Attestation, App Attest, and OTLP telemetry")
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
