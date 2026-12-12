package dev.lumen.report

import com.google.gson.Gson
import dev.lumen.AppScan
import dev.lumen.BackgroundCapability
import dev.lumen.DeviceInfo
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel
import dev.lumen.ScanReport
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * `lumen plan` reads the report that `lumen scan` wrote. Gson builds these data classes through
 * sun.misc.Unsafe, which lives in jdk.unsupported; the packaged runtime must keep that module.
 */
class ReportRoundTripTest {
    @Test
    fun `report json written by scan can be read back by plan`() {
        val dir = Files.createTempDirectory("lumen-roundtrip-").toFile()
        val app = AppScan(
            packageName = "com.example", versionCode = 1, uid = 10001, isSystem = false,
            installer = null, apkPaths = listOf("/data/app/base.apk"),
            backgroundCapabilities = listOf(BackgroundCapability("可获取唤醒锁", "android.permission.WAKE_LOCK")),
        )
        val files = ReportWriter.write(
            outputDir = dir,
            device = DeviceInfo("ABCDEF123456", "device", "Xiaomi", "Redmi", "23013RK75C", "mondrian", "15", "35", "fp", "arm64-v8a"),
            packages = emptyList(), scannedPackages = 1, failedPackages = emptySet(),
            apps = listOf(app),
            risks = listOf(RiskFinding("com.example", RiskLevel.REVIEW, "t", "r", listOf("e"))),
            warnings = emptyList(), showSensitive = false,
        )

        val back = Gson().fromJson(files.json.readText(), ScanReport::class.java)
        assertEquals("com.example", back.apps.single().packageName)
        assertEquals(RiskLevel.REVIEW, back.risks.single().level)
        assertEquals("****3456", back.device.serial)
    }
}
