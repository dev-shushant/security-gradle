package com.apparmorx.rasp

import android.os.Process
import android.util.Log
import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.shouldKillOnConfirmedHooking
import java.util.concurrent.atomic.AtomicBoolean

private const val TAG = "AppArmorX"

/**
 * Opt-in fast polling watchdog for confirmed hooking when [EnforcementPolicy.killOnConfirmedHooking]
 * is explicitly enabled on a non-debuggable build.
 */
public object AndroidHookWatchdog {
    private const val POLL_INTERVAL_MS = 750L
    private val started = AtomicBoolean(false)

    public fun start(policy: EnforcementPolicy, debuggable: Boolean) {
        if (!policy.killOnConfirmedHooking || debuggable) return
        if (!started.compareAndSet(false, true)) return
        val thread = Thread({ loop(policy, debuggable) }, "AppArmorX-hook-watchdog")
        thread.isDaemon = true
        thread.start()
    }

    private fun loop(policy: EnforcementPolicy, debuggable: Boolean) {
        while (true) {
            try {
                val evidence = NativeRaspBridge.scan()
                if (shouldKillOnConfirmedHooking(evidence, policy, debuggable)) {
                    Log.w(TAG, "Confirmed hooking evidence (fast watchdog); killOnConfirmedHooking is enabled, terminating process")
                    Process.killProcess(Process.myPid())
                    return
                }
            } catch (_: Exception) {
            }
            try {
                Thread.sleep(POLL_INTERVAL_MS)
            } catch (_: InterruptedException) {
                return
            }
        }
    }
}
