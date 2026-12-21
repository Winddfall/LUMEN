package dev.lumen.adb

import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AdbStreamingTest {
    // A local shell stands in for the adb executable. No daemon or device is used.
    private val adb = Adb("/bin/sh")

    @Test
    fun `raw stdout preserves binary data and excludes stderr`() {
        val args = listOf("-c", "printf '\\000\\377a\\n'; echo warning >&2")
        var bytes = byteArrayOf()
        assertTrue(adb.execRawStreaming(args) { bytes = it.readBytes() })
        assertContentEquals(byteArrayOf(0, -1, 97, 10), bytes)
    }

    @Test
    fun `the raw deadline covers a stalled read and joins the writer before returning`() {
        var finished = false
        val ok = adb.execRawStreaming(listOf("-c", "printf abc; exec sleep 6"), timeoutSec = 1) {
            try {
                assertContentEquals("abc".toByteArray(), it.readNBytes(3))
                it.read()
            } finally {
                finished = true
            }
        }
        assertFalse(ok)
        assertTrue(finished)
    }

    @Test
    fun `a line callback cannot outlive the command and mutate a replay`() {
        var finished = false
        val result = adb.execStreaming(listOf("-c", "echo first; echo stale"), timeoutSec = 1) {
            try {
                CountDownLatch(1).await(6, TimeUnit.SECONDS)
            } finally {
                finished = true
            }
        }
        assertTrue(result.timedOut)
        assertTrue(finished)
        assertEquals("first\n", result.output)
    }

    @Test
    fun `interruption stops the raw writer before leaving the calling thread`() {
        val started = CountDownLatch(1)
        val finished = CountDownLatch(1)
        var interrupted = false
        val caller = thread {
            try {
                adb.execRawStreaming(listOf("-c", "exec sleep 10")) {
                    try {
                        started.countDown()
                        it.read()
                    } finally {
                        finished.countDown()
                    }
                }
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        assertTrue(started.await(5, TimeUnit.SECONDS))
        caller.interrupt()
        caller.join(5_000)
        assertFalse(caller.isAlive)
        assertTrue(interrupted)
        assertEquals(0L, finished.count)
    }

    @Test
    fun `stream exceptions fail the transfer but errors propagate`() {
        val args = listOf("-c", "echo abc")
        assertFalse(adb.execRawStreaming(args) { throw IOException("write failed") })
        assertFailsWith<AssertionError> { adb.execRawStreaming(args) { throw AssertionError() } }
    }
}
