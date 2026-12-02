package com.apparmorx.samples.kmp

import android.app.Application
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.initAndroid
import io.ktor.client.request.post
import io.ktor.client.request.setBody

/**
 * Minimal Android + shared KMP host integration sample.
 *
 * Notice that the host app does NOT wire certificates, trust managers, keystore boilerplate,
 * BiometricPrompt dialogs, Play Integrity headers, or Gradle policy parsing — `AppArmorX.initAndroid(this)`
 * reads bundled `assets/apparmorx/policy.properties` (emitted by `com.apparmorx.security` Gradle plugin),
 * persists signed pin manifests in `noBackupFilesDir`, and configures `AppArmorX.httpClient` internally.
 */
class MinimalSampleApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppArmorX.initAndroid(this) {
            // Optional: supply remoteManifestUrl / telemetrySink / playIntegrityCloudProjectNumber
        }
    }
}

class SharedCheckoutRepository {
    suspend fun submitTransfer(payloadJson: String) {
        // Uses AppArmorX.httpClient: TLS SPKI pinning + mTLS (if configured) +
        // background near-expiry manifest refresh + hardware-backed request attestation
        AppArmorX.httpClient.post("https://api.example.com/v1/transfer") {
            setBody(payloadJson)
        }
    }

    fun currentPostureState(): String = AppArmorX.scan().state.name
}
