/*
 * Adapted from NOIR — Android leak audit.
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package dev.lumen.adb

import dev.lumen.DeviceLine
import dev.lumen.platform.Exec
import java.io.File
import java.util.concurrent.TimeUnit

data class ExecResult(
    val code: Int,
    val output: String,
    val timedOut: Boolean = false,
) {
    val ok: Boolean get() = code == 0 && !timedOut
}

class Adb(private val bin: String = "adb") {
    fun exec(args: List<String>, timeoutSec: Long = 180): ExecResult =
        runProcess(args, timeoutSec, null)

    fun execStreaming(
        args: List<String>,
        timeoutSec: Long = 0,
        onLine: (String) -> Unit,
    ): ExecResult = runProcess(args, timeoutSec, onLine)

    private fun runProcess(
        args: List<String>,
        timeoutSec: Long,
        onLine: ((String) -> Unit)?,
    ): ExecResult {
        val process = ProcessBuilder(Exec.argv(bin, args))
            .redirectErrorStream(true)
            .start()
        val output = StringBuilder()
        val reader = Thread {
            try {
                process.inputStream.bufferedReader().use { input ->
                    while (true) {
                        val line = input.readLine() ?: break
                        synchronized(output) { output.append(line).append('\n') }
                        try {
                            onLine?.invoke(line)
                        } catch (_: Exception) {
                            // Parsing/progress callbacks must not break process draining.
                        }
                    }
                }
            } catch (_: Exception) {
                // The process can be terminated after the deadline.
            }
        }
        reader.isDaemon = true
        reader.start()

        val finished = if (timeoutSec <= 0) {
            process.waitFor()
            true
        } else {
            process.waitFor(timeoutSec, TimeUnit.SECONDS)
        }
        if (!finished) {
            process.destroyForcibly()
            reader.join(2_000)
            return ExecResult(-1, synchronized(output) { output.toString() }, timedOut = true)
        }
        reader.join(2_000)
        return ExecResult(process.exitValue(), synchronized(output) { output.toString() })
    }

    fun shell(serial: String, command: String, timeoutSec: Long = 180): ExecResult =
        exec(listOf("-s", serial, "shell", command), timeoutSec)

    fun devices(): List<DeviceLine> = parseDeviceList(exec(listOf("devices", "-l"), timeoutSec = 30).output)

    fun push(serial: String, local: File, remote: String): ExecResult =
        exec(listOf("-s", serial, "push", local.absolutePath, remote), timeoutSec = 120)

    fun pull(serial: String, remote: String, local: File): ExecResult {
        local.parentFile?.mkdirs()
        return exec(listOf("-s", serial, "pull", remote, local.absolutePath), timeoutSec = 600)
    }

    /**
     * Runs an `adb` command (typically `exec-out`) and passes raw stdout bytes
     * directly to [onStream] without line buffering or character decoding.
     */
    fun execRawStreaming(
        args: List<String>,
        timeoutSec: Long = 600,
        onStream: (java.io.InputStream) -> Unit,
    ): Boolean {
        val process = ProcessBuilder(Exec.argv(bin, args))
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        var streamError: Throwable? = null
        try {
            process.inputStream.use(onStream)
        } catch (error: Throwable) {
            streamError = error
            process.destroyForcibly()
        }
        val finished = if (timeoutSec <= 0) {
            process.waitFor()
            true
        } else {
            process.waitFor(timeoutSec, TimeUnit.SECONDS)
        }
        if (!finished) {
            process.destroyForcibly()
            return false
        }
        if (streamError != null) return false
        return process.exitValue() == 0
    }
}

fun shellQuote(value: String): String = "'" + value.replace("'", "'\"'\"'") + "'"

private val deviceStates = setOf("device", "offline", "unauthorized", "recovery", "sideload", "bootloader", "fastbootd", "rescue")

internal fun parseDeviceList(output: String): List<DeviceLine> = output.lineSequence()
    .map(String::trim)
    .filter { it.isNotEmpty() && !it.startsWith("*") && it != "List of devices attached" }
    .mapNotNull { line ->
        val parts = line.split(Regex("\\s+"))
        if (parts.size < 2 || parts[1] !in deviceStates) return@mapNotNull null
        var model = ""
        var product = ""
        parts.drop(2).forEach { field ->
            if (field.startsWith("model:")) model = field.removePrefix("model:")
            if (field.startsWith("product:")) product = field.removePrefix("product:")
        }
        DeviceLine(parts[0], parts[1], model, product)
    }
    .toList()
