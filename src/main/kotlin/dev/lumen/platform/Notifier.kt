package dev.lumen.platform

import java.util.concurrent.TimeUnit

/** Desktop notification when a long scan finishes. Best effort: never fails the command. */
object Notifier {
    fun send(title: String, message: String): Boolean = try {
        val command = when {
            Platform.isMac -> listOf(
                "osascript", "-e",
                "display notification ${appleScript(message)} with title ${appleScript(title)} sound name \"Glass\"",
            )
            Platform.isWindows -> null
            else -> Platform.which("notify-send")?.let { listOf(it, title, message) }
        }
        if (command == null) {
            false
        } else {
            val process = ProcessBuilder(command).redirectErrorStream(true).start()
            process.inputStream.readAllBytes()
            process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0
        }
    } catch (_: Exception) {
        false
    }

    private fun appleScript(value: String): String =
        "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ") + "\""
}
