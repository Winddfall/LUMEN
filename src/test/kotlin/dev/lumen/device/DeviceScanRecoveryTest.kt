package dev.lumen.device

import dev.lumen.DeviceInfo
import dev.lumen.PackageRecord
import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import dev.lumen.model.ApkScanCache
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DeviceScanRecoveryTest {
    private val dir = Files.createTempDirectory("lumen-recovery-test-").toFile()
    private val phone = DeviceInfo("original", "device", "", "", "", "", "", "", "", "")
    private val progress = mutableListOf<ScanProgress>()

    @AfterTest
    fun cleanUp() {
        dir.deleteRecursively()
    }

    private fun scanner(
        scan: String,
        pull: String = "cp fixture.apk \"\$5\"",
        wait: String = "exit 0",
        push: String = ":",
        metadata: String = ":",
    ): DeviceScanner {
        ZipOutputStream(dir.resolve("fixture.apk").outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("assets/tiny.gguf"))
            zip.write("GGUF".toByteArray() + ByteArray(512))
            zip.closeEntry()
        }
        val fake = dir.resolve("adb")
        fake.writeText(
            """
            #!/bin/sh
            cd ${shellQuote(dir.path)} || exit 1
            [ "${'$'}1" = -s ] && [ "${'$'}2" = original ] || exit 1
            case "${'$'}3" in
              wait-for-device) echo wait >> waits; $wait ;;
              push)
                case "${'$'}5" in
                  */lumen_targets_*) cut -f1 "${'$'}4" | paste -sd, - >> targets ;;
                esac
                $push ;;
              pull) echo "${'$'}4" >> pulls; $pull ;;
              shell)
                case "${'$'}4" in
                  sh\ /data/local/tmp/lumen_scan_models_*.sh)
                    echo run >> rounds
                    $scan ;;
                  dumpsys\ package) $metadata ;;
                  rm\ -f*) exit 0 ;;
                esac ;;
              *) exit 1 ;;
            esac
            """.trimIndent() + "\n"
        )
        fake.setExecutable(true)
        return DeviceScanner(Adb(fake.path), ApkScanCache(dir.resolve("cache")))
    }

    private fun DeviceScanner.runScan(vararg names: String): DeviceScanResult {
        val packages = names.map { PackageRecord(it, "/$it/base.apk", 1L, null, false) }
        val result = scan(phone, packages) { progress += it }
        assertEquals(names.toSet(), result.completedPackages + result.failedPackages)
        assertTrue(result.completedPackages.intersect(result.failedPackages).isEmpty())
        val done = progress.filter { it.phase == "scan" }
        assertEquals(names.toSet(), done.map { it.packageName }.toSet())
        assertEquals((1..names.size).toList(), done.map { it.completed })
        return result
    }

    @Test
    fun `an interrupted device script replays only unfinished apps and discards partial records`() {
        val scanner = scanner(
            """
            if [ ! -f first ]; then
              touch first
              printf 'K\ta\t/a/base.apk\nD\ta\nD\ta\nD\tunknown\n'
              printf 'K\tb\t/stale.apk\nF\tb\tstale\n'
              exit 255
            fi
            printf 'D\ta\nK\tb\t/b/base.apk\nD\tb\n#DONE\n'
            """.trimIndent()
        )
        val result = scanner.runScan("a", "b")
        assertEquals(setOf("a", "b"), result.completedPackages)
        assertEquals(listOf("a,b", "b"), dir.resolve("targets").readLines())
        assertEquals(listOf("/a/base.apk", "/b/base.apk"), dir.resolve("pulls").readLines().sorted())
        assertEquals(listOf("reconnecting", "reconnected"), progress.map { it.phase }.filterNot { it == "scan" })
        assertTrue(result.apps.all { it.warnings.isEmpty() })
        assertEquals(listOf("/b/base.apk"), result.apps.single { it.packageName == "b" }.apkPaths)
    }

    @Test
    fun `only the final outcomes count after a retryable push and an incomplete successful shell exit`() {
        val scanner = scanner(
            push = "if [ ! -f pushed ]; then touch pushed; exit 255; fi",
            scan = """
                if [ ! -f first ]; then
                  touch first
                  printf 'F\ta\tfailed\nD\ta\nK\tb\t/b/incomplete.apk\n'
                  exit 0
                fi
                printf 'K\ta\t/a/base.apk\nD\ta\nK\tb\t/b/base.apk\nD\tb\n#DONE\n'
            """.trimIndent(),
        )
        val result = scanner.runScan("a", "b")
        assertTrue(result.failedPackages.isEmpty())
        assertEquals(2, dir.resolve("rounds").readLines().size)
        assertTrue(result.apps.all { it.warnings.isEmpty() })
    }

    @Test
    fun `a missing device is waited for only once across the batch and all pending transfers`() {
        val scanner = scanner(
            scan = "printf 'K\\ta\\t/a/base.apk\\nD\\ta\\n'; exit 255",
            pull = "exit 255",
            wait = "exit 1",
        )
        val result = scanner.runScan("a", "b", "c")
        assertEquals(setOf("a", "b", "c"), result.failedPackages)
        assertEquals(1, dir.resolve("waits").readLines().size)
        assertTrue(result.apps.all { it.warnings.isNotEmpty() })
        assertTrue(result.globalWarnings.any { it.contains("未能重新连接") })
    }

    @Test
    fun `device errors with a D marker and unacknowledged packages are both terminal failures`() {
        val result = scanner(
            scan = "printf 'F\\ta\\tfailed\\nD\\ta\\nD\\tb\\n#DONE\\n'"
        ).runScan("a", "b", "c")
        assertEquals(3, result.failedPackages.size)
        assertEquals(3, dir.resolve("rounds").readLines().size)
        assertFalse(dir.resolve("pulls").exists())
        assertTrue(result.apps.all { it.warnings.isNotEmpty() })
    }

    @Test
    fun `25 acknowledgements with 21 failed downloads and 111 missing markers yield 4 successes`() {
        val result = scanner(
            scan = """
                n=1
                while [ "${'$'}n" -le 25 ]; do
                  printf 'K\tp%s\t/p%s/base.apk\nD\tp%s\n' "${'$'}n" "${'$'}n" "${'$'}n"
                  n=${'$'}((n + 1))
                done
                exit 255
            """.trimIndent(),
            pull = """
                case "${'$'}4" in
                  /p[1-4]/*) cp fixture.apk "${'$'}5" ;;
                  *) echo 'Permission denied' >&2; exit 1 ;;
                esac
            """.trimIndent(),
        ).runScan(*(1..136).map { "p$it" }.toTypedArray())
        assertEquals(setOf("p1", "p2", "p3", "p4"), result.completedPackages)
        assertEquals(132, result.failedPackages.size)
        assertEquals(4, result.apps.count { it.hasScanClues })
        assertEquals(25, dir.resolve("pulls").readLines().size)
    }

    @Test
    fun `successful D markers cannot hide failed transfers or a corrupt APK`() {
        val scanner = scanner(
            scan = """
                for p in a b c d; do printf 'K\t%s\t/%s/base.apk\nD\t%s\n' "${'$'}p" "${'$'}p" "${'$'}p"; done
                printf '#DONE\n'
            """.trimIndent(),
            pull = """
                case "${'$'}4" in
                  /a/*) echo 'Permission denied' >&2; exit 1 ;;
                  /b/*) echo broken > "${'$'}5" ;;
                  /c/*) if [ ! -f first ]; then touch first; echo broken > "${'$'}5"; else cp fixture.apk "${'$'}5"; fi ;;
                  /d/*) cp fixture.apk "${'$'}5" ;;
                esac
            """.trimIndent(),
        )
        val result = scanner.runScan("a", "b", "c", "d")
        assertEquals(setOf("a", "b"), result.failedPackages)
        assertEquals(setOf("c", "d"), result.completedPackages)
        assertTrue(result.apps.single { it.packageName == "b" }.warnings.single().contains("分析失败"))
        assertTrue(result.apps.single { it.packageName == "c" }.warnings.isEmpty())
        assertEquals(2, dir.resolve("cache").listFiles().orEmpty().size)
    }
}
