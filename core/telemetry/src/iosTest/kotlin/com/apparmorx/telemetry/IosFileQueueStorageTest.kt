package com.apparmorx.telemetry

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSDate
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.timeIntervalSince1970
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@OptIn(ExperimentalForeignApi::class)
class IosFileQueueStorageTest {
    @Test
    fun persistsEvictsAndClearsLinesOnSimulatorDisk() {
        val dir = "${NSTemporaryDirectory()}apparmorx_q_${NSDate().timeIntervalSince1970.toLong()}"
        val filePath = "$dir/events.queue"
        try {
            val queue = OfflineEventQueue(FileQueueStorage(filePath), maxCapacity = 2)
            queue.enqueue("""{"id":"1"}""")
            queue.enqueue("""{"id":"2"}""")
            queue.enqueue("""{"id":"3"}""")
            assertTrue(NSFileManager.defaultManager.fileExistsAtPath(filePath))

            val reopened = OfflineEventQueue(FileQueueStorage(filePath), maxCapacity = 2)
            assertEquals(2, reopened.size())
            assertEquals(listOf("""{"id":"2"}""", """{"id":"3"}"""), reopened.popBatch(2))
            assertEquals(0, reopened.size())
            reopened.clear()
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dir, error = null)
        }
    }
}
