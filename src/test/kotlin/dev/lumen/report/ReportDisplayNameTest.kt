package dev.lumen.report

import dev.lumen.AppScan
import dev.lumen.Confidence
import dev.lumen.DeviceInfo
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.PackageRecord
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertTrue

class ReportDisplayNameTest {
    @Test
    fun `the display name appears next to the package everywhere it is listed`() {
        val dir = Files.createTempDirectory("lumen-name-").toFile()
        val app = AppScan(
            packageName = "com.taobao.taobao", versionCode = 1, uid = 10001, isSystem = false,
            installer = null, apkPaths = listOf("/data/app/base.apk"), displayName = "淘宝",
            modelArtifacts = listOf(ModelArtifact("GGUF", ModelCategory.LLM, "APK", "assets/qwen.gguf", 1024, confidence = Confidence.OBSERVED)),
        )
        val files = ReportWriter.write(
            outputDir = dir,
            device = DeviceInfo("ABCDEF123456", "device", "Xiaomi", "Redmi", "23013RK75C", "mondrian", "15", "35", "fp", "arm64-v8a"),
            packages = listOf(PackageRecord("com.taobao.taobao", "/data/app/base.apk", 1, 10001, false)),
            scannedPackages = 1, failedPackages = emptySet(),
            apps = listOf(app),
            risks = listOf(RiskFinding("com.taobao.taobao", RiskLevel.REVIEW, "t", "r", emptyList())),
            warnings = emptyList(),
        )
        val md = files.markdown.readText()
        assertTrue("**淘宝**" in md, "markdown should show the app name")
        assertTrue("### 淘宝 · `com.taobao.taobao`" in md, "heading should lead with the name")
        val inventory = files.inventory.readText().lines()
        assertTrue(inventory.first().startsWith("package\tname\t"))
        assertTrue(inventory[1].split('\t')[1] == "淘宝")
    }
}
