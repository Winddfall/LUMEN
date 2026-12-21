package dev.lumen.device

import dev.lumen.adb.Adb
import dev.lumen.adb.ExecResult
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

// adb shell/exec-out can exit 255 with no diagnostic when USB disappears.
internal val ExecResult.disconnected: Boolean
    get() = timedOut || code == -1 || code == 255 || (!ok && transportError.containsMatchIn(output.takeLast(1024)))

private val transportError = Regex(
    """device (?:'.*?' )?(?:offline|not found|unauthorized)|no devices?/emulators|connection (?:reset|closed|aborted)|error: closed|protocol fault|disconnected|broken pipe|failed to read response""",
    RegexOption.IGNORE_CASE,
)

/** One recovery gate shared by the device script and all workers of a single read-only scan. */
internal class ScanConnection(
    private val adb: Adb,
    val serial: String,
    private val onPhase: (String) -> Unit = {},
) {
    private val retries = AtomicInteger()
    private val resumedBytes = AtomicLong()
    private var available = true
    @Volatile private var recoveries = 0
    private var lastRecovery = 0L

    val hasReconnected: Boolean get() = recoveries > 0

    @Synchronized
    fun isAvailable(): Boolean = available

    fun resumed(bytes: Long) {
        resumedBytes.addAndGet(bytes)
    }

    fun retry(disconnected: Boolean): Boolean {
        retries.incrementAndGet()
        if (!disconnected) {
            Thread.sleep(150)
            return isAvailable()
        }
        val noticedAt = System.nanoTime()
        synchronized(this) {
            if (!available) return false
            // All workers can lose the same connection. Only the first waits and updates the UI.
            if (recoveries > 0 && noticedAt <= lastRecovery) return true
            onPhase("reconnecting")
            val wait = adb.exec(listOf("-s", serial, "wait-for-device"), timeoutSec = 30)
            available = wait.ok
            if (available) {
                recoveries++
                lastRecovery = System.nanoTime()
                onPhase("reconnected")
            }
            return available
        }
    }

    /** Retry read-only commands only after a transport interruption, never replay device writes. */
    fun read(command: () -> ExecResult): ExecResult {
        if (!isAvailable()) return ExecResult(255, "")
        var result = command()
        repeat(2) {
            if (!result.disconnected || !retry(disconnected = true)) return result
            result = command()
        }
        return result
    }

    fun summary(): String? {
        if (retries.get() == 0) return null
        val actions = buildList {
            if (recoveries > 0) add("已重新连接原手机 $recoveries 次")
            add("重试 ${retries.get()} 次")
            val bytes = resumedBytes.get()
            if (bytes > 0) {
                val amount = if (bytes < 1024 * 1024) "不足 1 MiB" else "${bytes / (1024 * 1024)} MiB"
                add("已从断点继续传输安装包，复用 $amount")
            }
            if (!isAvailable()) add("未能重新连接，请检查数据线和手机授权后重新扫描")
        }
        return actions.joinToString("，")
    }
}
