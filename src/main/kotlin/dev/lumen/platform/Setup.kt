package dev.lumen.platform

import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Duration
import java.util.concurrent.TimeUnit

enum class ToolState { READY, MISSING }

data class ToolStatus(
    val name: String,
    val purpose: String,
    val state: ToolState,
    val path: String?,
    val howToInstall: String,
)

/** Where LUMEN keeps tools it downloads itself. */
object LumenHome {
    val dir: File get() = File(System.getProperty("user.home"), ".lumen")
    val tools: File get() = File(dir, "tools")
    val adb: File get() = File(tools, "platform-tools/${if (Platform.isWindows) "adb.exe" else "adb"}")
}

object Setup {
    fun inspectAdb(adbOverride: String? = null): ToolStatus {
        val adb = Platform.findAdb(adbOverride) ?: LumenHome.adb.takeIf { it.canExecute() }?.absolutePath
        return ToolStatus(
            name = "adb",
            purpose = "扫描 Android 设备",
            state = if (adb != null) ToolState.READY else ToolState.MISSING,
            path = adb,
            howToInstall = "lumen setup 会下载 Google 官方 platform-tools 到 ~/.lumen/tools",
        )
    }

    fun platformToolsUrl(): String {
        val os = when {
            Platform.isWindows -> "windows"
            Platform.isMac -> "darwin"
            else -> "linux"
        }
        return "https://dl.google.com/android/repository/platform-tools-latest-$os.zip"
    }

    /** Downloads and unpacks Google's platform-tools. Returns the adb path. Throws with a readable message. */
    fun installAdb(progress: (String) -> Unit): File {
        val target = LumenHome.tools.apply { mkdirs() }
        val zip = File(target, "platform-tools.zip")
        val url = platformToolsUrl()
        progress("下载 $url")
        try {
            val client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(20))
                .build()
            val request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(5)).GET().build()
            val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
            if (response.statusCode() != 200) error("服务器返回 HTTP ${response.statusCode()}")
            response.body().use { Files.copy(it, zip.toPath(), StandardCopyOption.REPLACE_EXISTING) }
        } catch (error: Exception) {
            zip.delete()
            throw SetupException(
                "下载 platform-tools 失败：${error.message ?: error::class.simpleName}",
                "检查网络或代理后重试；也可以手动下载 $url ，解压后用 --adb 指定路径。",
            )
        }
        if (zip.length() < 1_000_000) {
            zip.delete()
            throw SetupException("下载的文件异常（${zip.length()} 字节）", "可能被代理或网关拦截，换个网络后重试。")
        }
        progress("解压")
        val dest = File(target, "platform-tools")
        if (dest.exists()) dest.deleteRecursively()
        if (!unzip(zip, target)) {
            throw SetupException("解压失败", "确认磁盘空间充足，然后重试 lumen setup。")
        }
        zip.delete()
        val adb = LumenHome.adb
        if (!adb.isFile) throw SetupException("解压后没有找到 adb", "删除 ${target.absolutePath} 后重试。")
        adb.setExecutable(true)
        if (!Platform.isWindows) {
            File(dest, "fastboot").setExecutable(true)
        }
        return adb
    }

    private fun unzip(zip: File, into: File): Boolean = try {
        val command = if (Platform.isWindows) {
            listOf("powershell", "-NoProfile", "-Command", "Expand-Archive -Force '${zip.absolutePath}' '${into.absolutePath}'")
        } else {
            listOf("unzip", "-q", "-o", zip.absolutePath, "-d", into.absolutePath)
        }
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        process.inputStream.readAllBytes()
        process.waitFor(120, TimeUnit.SECONDS) && process.exitValue() == 0
    } catch (_: Exception) {
        false
    }
}

class SetupException(override val message: String, val hint: String) : Exception(message)
