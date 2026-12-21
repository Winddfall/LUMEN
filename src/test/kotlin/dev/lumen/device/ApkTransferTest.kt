package dev.lumen.device

import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import dev.lumen.model.ApkStreamExtractor
import dev.lumen.model.sha256
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ApkTransferTest {
    private val dir = Files.createTempDirectory("lumen-transfer-").toFile()
    private val source = dir.resolve("a'b test.apk").apply { writeText("0123456789") }
    private val local = dir.resolve("target.apk")
    private val calls = dir.resolve("calls")
    private val offsets = dir.resolve("offsets")

    @AfterTest
    fun cleanUp() {
        dir.deleteRecursively()
    }

    @Test
    fun `a short successful pull resumes from the next byte across repeated short reads`() {
        assertTrue(download(pull = "printf 01 > \"\$5\"", stream = "sh -c \"\$4\" | head -c 1"))
        assertEquals(source.readText(), local.readText())
        assertEquals((3..10).map { "+$it" }, offsets.readLines())
        assertEquals(1, calls.readLines().count { it == "pull" })
        assertTrue("wait-for-device" in calls.readLines())
    }

    @Test
    fun `nonzero exit retains partial pull and partial stream bytes`() {
        val stream = """
            if [ ! -f first ]; then
                touch first
                printf 34
                exit 255
            fi
            sh -c "${'$'}4"
        """.trimIndent()
        assertTrue(download(stream = stream))
        assertEquals(listOf("+4", "+6"), offsets.readLines())
        assertEquals(source.readText(), local.readText())
    }

    @Test
    fun `adb can remove its partial file and the original listing can lack metadata`() {
        assertTrue(download(pull = "exit 255", size = null, mtime = null))
        assertEquals(listOf("+1"), offsets.readLines())
        assertEquals(source.readText(), local.readText())
    }

    @Test
    fun `a failed pull without diagnostics can recover from byte zero`() {
        assertTrue(download(pull = "exit 1"))
        assertEquals(listOf("+1"), offsets.readLines())
        assertEquals(source.readText(), local.readText())
    }

    @Test
    fun `same length with a corrupt prefix never reaches analysis`() {
        assertFalse(download(pull = "printf 0XX > \"\$5\"; exit 255"))
        assertTrue(offsets.exists())
        assertFalse(local.exists())
    }

    @Test
    fun `an APK updated during the transfer invalidates its partial file`() {
        assertFalse(download(stat = "if [ -e offsets ]; then echo 10 99; else echo 10 42; fi"))
        assertFalse(local.exists())
    }

    @Test
    fun `a large file uses resumable transfer from the first byte even before a disconnect`() {
        val advertised = ApkStreamExtractor.STREAM_THRESHOLD_BYTES
        assertFalse(download(size = advertised, stat = "echo $advertised 42", stream = "printf 01"))
        assertEquals("+1", offsets.readLines().first())
        assertEquals("+3", offsets.readLines()[1])
        assertFalse("pull" in calls.readLines())
        assertFalse(local.exists())
    }

    @Test
    fun `after reconnection the next large APK is checked for changes before any transfer`() {
        assertFalse(download(size = ApkStreamExtractor.STREAM_THRESHOLD_BYTES, reconnected = true))
        assertEquals(listOf("wait-for-device", "shell"), calls.readLines())
        assertFalse(local.exists())
    }

    @Test
    fun `without sha256sum a fresh pull is required`() {
        val pull = """
            if [ ! -f first ]; then
                touch first
                printf 012 > "${'$'}5"
                exit 255
            fi
            [ ! -f "${'$'}5" ] && cp "${'$'}4" "${'$'}5"
        """.trimIndent()
        assertTrue(download(pull = pull, checksum = "exit 127"))
        assertEquals(2, calls.readLines().count { it == "pull" })
        assertFalse(offsets.exists())
        assertEquals(source.readText(), local.readText())
    }

    @Test
    fun `an empty byte stream and repeated failed pulls have bounded retries`() {
        assertFalse(download(stream = "exit 0"))
        assertEquals(2, offsets.readLines().size)
        assertEquals(3, calls.readLines().count { it == "pull" })
        assertFalse(local.exists())
    }

    @Test
    fun `permission errors never cause a reconnect`() {
        assertFalse(download(pull = "echo 'Permission denied' >&2; exit 1"))
        assertEquals(listOf("pull"), calls.readLines())
        assertFalse(local.exists())
    }

    @Test
    fun `failed reconnect leaves no partial file and does not select a different phone`() {
        assertFalse(download(wait = "exit 1"))
        assertEquals(listOf("pull", "wait-for-device"), calls.readLines())
        assertFalse(local.exists())
    }

    private fun download(
        pull: String = "printf 012 > \"\$5\"; exit 255",
        stream: String = "sh -c \"\$4\"",
        stat: String = "echo 10 42",
        checksum: String = "echo ${sha256(source.readBytes())}",
        wait: String = "exit 0",
        size: Long? = 10L,
        mtime: Long? = 42L,
        reconnected: Boolean = false,
    ): Boolean {
        val script = dir.resolve("adb")
        script.writeText(
            """
            #!/bin/sh
            cd ${shellQuote(dir.absolutePath)} || exit 1
            [ "${'$'}1" = -s ] && [ "${'$'}2" = original ] || exit 1
            echo "${'$'}3" >> calls
            case "${'$'}3" in
                pull) $pull ;;
                wait-for-device) $wait ;;
                shell)
                    case "${'$'}4" in
                        stat\ *) $stat ;;
                        sha256sum\ *) $checksum ;;
                        *) exit 1 ;;
                    esac ;;
                exec-out)
                    echo "${'$'}4" | cut -d ' ' -f 3 >> offsets
                    $stream ;;
                *) exit 1 ;;
            esac
            """.trim() + "\n"
        )
        script.setExecutable(true)
        val adb = Adb(script.path)
        val connection = ScanConnection(adb, "original")
        if (reconnected) assertTrue(connection.retry(disconnected = true))
        return ApkTransfer(adb, connection).download(source.path, local, size, mtime)
    }
}
