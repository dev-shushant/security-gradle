package com.apparmorx.telemetry

/** Abstraction for bounded line-oriented persistence across JVM, Android, and iOS. */
public interface QueueStorage {
    public fun readLines(): List<String>
    public fun writeLines(lines: List<String>)
    public fun clear()
}

/** Simple in-memory [QueueStorage] for tests and ephemeral telemetry sinks. */
public class InMemoryQueueStorage : QueueStorage {
    private var lines: List<String> = emptyList()

    override fun readLines(): List<String> = lines

    override fun writeLines(lines: List<String>) {
        this.lines = lines.toList()
    }

    override fun clear() {
        lines = emptyList()
    }
}

/**
 * Bounded persistent offline event queue for telemetry incidents using FIFO eviction.
 * Guarantees zero disk exhaustion by enforcing [maxCapacity] (default 50 events).
 */
public class OfflineEventQueue(
    private val storage: QueueStorage,
    public val maxCapacity: Int = DEFAULT_MAX_CAPACITY,
) {
    private val lock = TelemetryLock()

    init {
        require(maxCapacity > 0) { "maxCapacity must be positive" }
    }

    public fun enqueue(eventJson: String): Unit = lock.withLock {
        val sanitized = eventJson.replace('\n', ' ').replace('\r', ' ').trim()
        if (sanitized.isEmpty()) return@withLock
        try {
            val lines = storage.readLines().filter { it.isNotBlank() }
            val updated = if (lines.size >= maxCapacity) {
                val dropCount = (lines.size - maxCapacity + 1).coerceAtLeast(1)
                lines.drop(dropCount) + sanitized
            } else {
                lines + sanitized
            }
            storage.writeLines(updated)
        } catch (_: Exception) {
            // Persistence failure must never crash the host application.
        }
    }

    public fun popBatch(count: Int): List<String> = lock.withLock {
        if (count <= 0) return@withLock emptyList()
        return@withLock try {
            val lines = storage.readLines().filter { it.isNotBlank() }
            if (lines.isEmpty()) return@withLock emptyList()
            val popped = lines.take(count)
            val remaining = lines.drop(count)
            storage.writeLines(remaining)
            popped
        } catch (_: Exception) {
            emptyList()
        }
    }

    public fun size(): Int = lock.withLock {
        try {
            storage.readLines().count { it.isNotBlank() }
        } catch (_: Exception) {
            0
        }
    }

    public fun clear(): Unit = lock.withLock {
        try {
            storage.clear()
        } catch (_: Exception) {
        }
    }

    public companion object {
        public const val DEFAULT_MAX_CAPACITY: Int = 50
    }
}
