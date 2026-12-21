/*
 * Adapted from NOIR — Android leak audit.
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package dev.lumen.adb

import dev.lumen.DeviceLine
import dev.lumen.platform.Exec
import java.io.File
import java.io.InputStream
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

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
        val code = drain(process, timeoutSec) { stdout ->
            stdout.bufferedReader().use { input ->
                while (!Thread.currentThread().isInterrupted) {
                    val line = input.readLine() ?: break
                    output.append(line).append('\n')
                    try {
                        onLine?.invoke(line)
                    } catch (error: InterruptedException) {
                        throw error
                    } catch (_: Exception) {
                        // Parsing/progress callbacks must not break process draining.
                    }
                }
            }
        }
        return ExecResult(code ?: -1, output.toString(), timedOut = code == null)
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
        onStream: (InputStream) -> Unit,
    ): Boolean {
        val process = ProcessBuilder(Exec.argv(bin, args))
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        return drain(process, timeoutSec, onStream) == 0
    }

    // One deadline covers both a blocked stdout read and process exit. A retry must
    // never race the previous callback while it is still appending to the same file.
    private fun drain(process: Process, timeoutSec: Long, consume: (InputStream) -> Unit): Int? {
        var code = -1
        var failure: Throwable? = null
        val reader = thread(name = "lumen-adb-output", isDaemon = true) {
            try {
                process.inputStream.use(consume)
                code = process.waitFor()
            } catch (error: Throwable) {
                failure = error
            }
        }
        val timedOut = try {
            reader.join(TimeUnit.SECONDS.toMillis(timeoutSec.coerceAtLeast(0)))
            reader.isAlive
        } finally {
            if (reader.isAlive) reader.interrupt()
            if (process.isAlive) process.destroyForcibly().waitFor()
            reader.join()
        }
        val error = failure
        if (error != null && error !is Exception) throw error
        if (timedOut) return null
        if (error is InterruptedException) throw error
        return code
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
