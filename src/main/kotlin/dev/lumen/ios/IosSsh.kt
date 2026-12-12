package dev.lumen.ios

import dev.lumen.platform.Platform
import java.io.File
import java.util.concurrent.TimeUnit

data class SshConfig(
    val host: String = "127.0.0.1",
    val port: Int = 2222,
    val user: String = "root",
    val identity: String? = null,
    val knownHosts: String? = null,
    val connectTimeoutSec: Int = 10,
    val multiplex: Boolean = true,
)

data class SshResult(
    val code: Int,
    val output: String,
    val timedOut: Boolean = false,
) {
    val ok: Boolean get() = code == 0 && !timedOut
}

class IosSshException(
    override val message: String,
    val hint: String,
) : Exception(message)

interface IosRemote {
    val targetLabel: String
    fun exec(script: String, timeoutSec: Long = 600): SshResult

    /**
     * Runs [script] and hands its raw stdout to [consumer] (binary safe).
     * Returns null when the command failed before producing a usable stream.
     * The default implementation exists for test doubles.
     */
    fun <T> execStream(script: String, timeoutSec: Long = 600, consumer: (java.io.InputStream) -> T): T? {
        val result = exec(script, timeoutSec)
        if (!result.ok) return null
        return consumer(result.output.toByteArray(Charsets.ISO_8859_1).inputStream())
    }
}

/**
 * Executes read-only shell scripts on a jailbroken iOS device over SSH.
 * The caller is responsible for starting an iproxy tunnel when using USB.
 */
class IosSsh(
    private val config: SshConfig,
    private val sshBinary: String = Platform.which("ssh")
        ?: throw IosSshException("找不到 ssh", "macOS 应自带 OpenSSH；检查 /usr/bin/ssh。"),
) : IosRemote {
    override val targetLabel: String
        get() = "${config.user}@${config.host}:${config.port}"

    init {
        require(config.host.isNotBlank()) { "iOS SSH host 不能为空" }
        require(config.user.matches(Regex("[A-Za-z0-9._-]+"))) { "iOS SSH 用户不合法" }
        require(config.port in 1..65535) { "iOS SSH 端口不合法" }
        config.identity?.let {
            if (!File(it).isFile) {
                throw IosSshException("SSH 私钥不存在：$it", "使用 --identity 指向可用的私钥文件。")
            }
        }
    }

    override fun exec(script: String, timeoutSec: Long): SshResult {
        return try {
            runProcess(listOf(sshBinary) + sshArgs(), script, timeoutSec)
        } catch (error: Exception) {
            throw IosSshException(
                "无法启动 SSH：${error.message ?: error::class.simpleName}",
                "确认 iPad 已越狱；palera1n 内置 Dropbear 使用设备端 44 端口，先运行 iproxy 2222 44。",
            )
        }
    }

    override fun <T> execStream(script: String, timeoutSec: Long, consumer: (java.io.InputStream) -> T): T? {
        val process = ProcessBuilder(listOf(sshBinary) + sshArgs())
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        val watchdog = Thread {
            try {
                if (!process.waitFor(timeoutSec, TimeUnit.SECONDS)) process.destroyForcibly()
            } catch (_: InterruptedException) {
                // Stream finished first.
            }
        }.apply { isDaemon = true; start() }
        return try {
            process.outputStream.bufferedWriter().use { stdin ->
                stdin.write(script)
                if (!script.endsWith("\n")) stdin.newLine()
            }
            val value = process.inputStream.buffered(1 shl 16).use(consumer)
            process.waitFor(30, TimeUnit.SECONDS)
            if (process.isAlive) process.destroyForcibly()
            value.takeIf { process.exitValue() == 0 }
        } catch (_: Exception) {
            process.destroyForcibly()
            null
        } finally {
            watchdog.interrupt()
        }
    }

    private fun sshArgs(): List<String> {
        val knownHosts = config.knownHosts
            ?: File(System.getProperty("user.home"), ".ssh/known_hosts").absolutePath
        File(knownHosts).parentFile?.mkdirs()

        val args = mutableListOf(
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=${config.connectTimeoutSec}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=$knownHosts",
            "-p", config.port.toString(),
        )
        if (config.multiplex) {
            // Reuse one TCP/SSH session for the hundreds of small reads a deep scan makes.
            // macOS caps Unix socket paths at 104 bytes and java.io.tmpdir is far longer
            // than that, so the control socket lives under /tmp instead.
            val controlDir = File("/tmp", "lumen-ssh-${System.getProperty("user.name", "user")}")
            controlDir.mkdirs()
            args += listOf(
                "-o", "ControlMaster=auto",
                "-o", "ControlPath=${File(controlDir, "%C").absolutePath}",
                "-o", "ControlPersist=120",
            )
        }
        config.identity?.let {
            args += "-i"
            args += File(it).absolutePath
        }
        args += "${config.user}@${config.host}"
        // palera1n ships plutil and friends in /cores/binpack, which a Procursus OpenSSH
        // session does not add to PATH the way the bundled dropbear does.
        args += "PATH=/cores/binpack/usr/bin:/cores/binpack/usr/sbin:/cores/binpack/sbin:/cores/binpack/bin:\$PATH sh -s"
        return args
    }

    private fun runProcess(argv: List<String>, script: String, timeoutSec: Long): SshResult {
        val process = ProcessBuilder(argv)
            .redirectErrorStream(true)
            .start()
        val output = StringBuilder()
        val reader = Thread {
            try {
                process.inputStream.bufferedReader().use { input ->
                    while (true) {
                        val line = input.readLine() ?: break
                        synchronized(output) { output.append(line).append('\n') }
                    }
                }
            } catch (_: Exception) {
                // Process termination closes the stream.
            }
        }.apply {
            isDaemon = true
            start()
        }

        try {
            process.outputStream.bufferedWriter().use { stdin ->
                stdin.write(script)
                if (!script.endsWith("\n")) stdin.newLine()
            }
        } catch (_: java.io.IOException) {
            // ssh exited before reading the script (refused/reset connection);
            // its own error message is in the output stream.
        }

        val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            reader.join(2_000)
            return SshResult(-1, synchronized(output) { output.toString() }, timedOut = true)
        }
        reader.join(2_000)
        return SshResult(process.exitValue(), synchronized(output) { output.toString() })
    }
}
