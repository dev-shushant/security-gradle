package com.apparmorx.telemetry

public actual class TelemetryLock actual constructor() {
    private val monitor = Any()

    public actual fun <T> withLock(block: () -> T): T = synchronized(monitor) { block() }
}
