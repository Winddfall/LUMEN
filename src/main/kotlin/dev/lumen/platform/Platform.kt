/*
 * Adapted from NOIR — Android leak audit.
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package dev.lumen.platform

import java.io.File

object Platform {
    private val osName = System.getProperty("os.name").lowercase()

    val isWindows: Boolean = osName.contains("win")
    val isMac: Boolean = osName.contains("mac")

    fun describe(): String = "${System.getProperty("os.name")} ${System.getProperty("os.arch")}"

    fun findAdb(): String? {
        System.getenv("ADB")?.takeIf { it.isNotBlank() }?.takeIf(::usable)?.let { return it }
        which("adb")?.let { return it }

        val home = System.getProperty("user.home")
        val candidates = buildList {
            add(File(home, ".lumen/tools/platform-tools/${if (isWindows) "adb.exe" else "adb"}").absolutePath)
            if (isWindows) {
                val local = System.getenv("LOCALAPPDATA") ?: "$home\\AppData\\Local"
                add("$local\\Android\\Sdk\\platform-tools\\adb.exe")
                add("$home\\platform-tools\\adb.exe")
            } else {
                add("/opt/homebrew/bin/adb")
                add("/usr/local/bin/adb")
                add("$home/Developer/platform-tools/adb")
                add("$home/Library/Android/sdk/platform-tools/adb")
            }
        }
        return candidates.firstOrNull(::usable)
    }

    fun findSsh(): String? {
        which("ssh")?.let { return it }
        if (!isWindows) {
            listOf("/usr/bin/ssh", "/opt/homebrew/bin/ssh", "/usr/local/bin/ssh")
                .firstOrNull(::usable)?.let { return it }
        }
        return null
    }

    fun findIproxy(): String? {
        which("iproxy")?.let { return it }
        if (!isWindows) {
            listOf("/opt/homebrew/bin/iproxy", "/usr/local/bin/iproxy", "/usr/bin/iproxy")
                .firstOrNull(::usable)?.let { return it }
        }
        return null
    }

    fun which(command: String): String? {
        val path = System.getenv("PATH") ?: return null
        val extensions = if (isWindows) listOf(".exe", ".bat", ".cmd", "") else listOf("")
        for (dir in path.split(File.pathSeparator)) {
            if (dir.isBlank()) continue
            for (extension in extensions) {
                val candidate = File(dir, command + extension)
                if (candidate.isFile && (candidate.canExecute() || isWindows)) {
                    return candidate.absolutePath
                }
            }
        }
        return null
    }

    private fun usable(path: String): Boolean =
        File(path).let { it.isFile && (isWindows || it.canExecute()) }
}

object Exec {
    fun argv(bin: String, args: List<String>): List<String> {
        val lower = bin.lowercase()
        return if (Platform.isWindows && (lower.endsWith(".bat") || lower.endsWith(".cmd"))) {
            listOf("cmd", "/c", bin) + args
        } else {
            listOf(bin) + args
        }
    }
}
