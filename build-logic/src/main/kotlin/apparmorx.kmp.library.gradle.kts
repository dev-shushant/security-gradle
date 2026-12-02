import com.android.build.api.dsl.KotlinMultiplatformAndroidLibraryTarget
import org.gradle.api.plugins.ExtensionAware
import org.gradle.api.publish.PublishingExtension
import org.gradle.api.publish.maven.MavenPublication

plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
    `maven-publish`
}

kotlin {
    explicitApi()
    jvmToolchain(17)
    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }
    applyDefaultHierarchyTemplate()

    jvm()

    (this as ExtensionAware).extensions.configure<KotlinMultiplatformAndroidLibraryTarget>("android") {
        compileSdk = 37
        minSdk = 24
        withHostTestBuilder {}.configure {}
    }

    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}

val projectName = project.name
val moduleArtifactPrefix = if (project.path.startsWith(":core:")) "core-$projectName" else projectName
val localCandidateRepoPath = providers.gradleProperty("apparmorx.candidateRepository").orNull

extensions.configure<PublishingExtension> {
    publications.withType(MavenPublication::class.java).configureEach {
        val orig = artifactId
        if (moduleArtifactPrefix != projectName && (orig == projectName || orig.startsWith("$projectName-"))) {
            artifactId = moduleArtifactPrefix + orig.removePrefix(projectName)
        }
        pom {
            licenses {
                license {
                    name.set("The Apache License, Version 2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                }
            }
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
    if (localCandidateRepoPath != null) {
        repositories {
            maven {
                name = "candidate"
                url = uri(file(localCandidateRepoPath))
            }
        }
    }
}
