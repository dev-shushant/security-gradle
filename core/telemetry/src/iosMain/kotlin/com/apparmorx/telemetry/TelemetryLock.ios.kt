package com.apparmorx.telemetry

import platform.Foundation.NSLock

public actual class TelemetryLock actual constructor() {
    private val lock = NSLock()

    public actual fun <T> withLock(block: () -> T): T {
        lock.lock()
        return try {
            block()
        } finally {
            lock.unlock()
        }
    }
}
