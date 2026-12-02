package com.apparmorx.telemetry

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals

class JvmFileQueueStorageTest {
    @Test
    fun persistsEvictsAndClearsLinesOnDisk() {
        val dir = Files.createTempDirectory("apparmorx-queue-test").toFile()
        try {
            val file = dir.resolve("events.queue")
            val queue = OfflineEventQueue(FileQueueStorage(file), maxCapacity = 2)
            queue.enqueue("""{"id":"1"}""")
            queue.enqueue("""{"id":"2"}""")
            queue.enqueue("""{"id":"3"}""")

            // Re-open fresh instance from disk to verify persistence
            val reopened = OfflineEventQueue(FileQueueStorage(file), maxCapacity = 2)
            assertEquals(2, reopened.size())
            assertEquals(listOf("""{"id":"2"}""", """{"id":"3"}"""), reopened.popBatch(2))
            assertEquals(0, reopened.size())
            reopened.enqueue("""{"id":"4"}""")
            reopened.clear()
            assertEquals(0, reopened.size())
        } finally {
            dir.deleteRecursively()
        }
    }
}
