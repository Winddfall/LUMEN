package dev.lumen.report

import dev.lumen.AppScan
import dev.lumen.ConfigArtifact
import dev.lumen.DeviceInfo
import dev.lumen.PromptEvidence
import dev.lumen.PackageRecord
import dev.lumen.Confidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReportWriterTest {
    @Test
    fun `default report contains prompt hash but not prompt text`() {
        val directory = Files.createTempDirectory("lumen-report-").toFile()
        val app = AppScan(
            packageName = "com.example",
            versionCode = 1,
            uid = 10123,
            isSystem = false,
            installer = null,
            apkPaths = listOf("/data/app/base.apk"),
            configArtifacts = listOf(
                ConfigArtifact(
                    container = "external-storage",
                    path = "/cache/config.json",
                    sizeBytes = 100,
                    sha256 = "abc",
                    llmCandidate = true,
                    referencesModel = false,
                    embeddedModel = true,
                    modelFields = listOf("$.llm_model"),
                    promptFields = listOf(
                        PromptEvidence(
                            field = "$.system_prompt",
                            valueLength = 12,
                            valueSha256 = "def",
                            revealedText = null,
                        )
                    ),
                )
            ),
        )
        val files = ReportWriter.write(
            outputDir = directory,
            device = DeviceInfo(
                serial = "ABCDEF123456",
                state = "device",
                manufacturer = "vivo",
                brand = "vivo",
                model = "test",
                product = "test",
                androidRelease = "16",
                sdk = "36",
                fingerprint = "test",
                abi = "arm64-v8a",
            ),
            packages = listOf(PackageRecord("com.example", "/data/app/base.apk", 1, 10123, false)),
            scannedPackages = 1,
            failedPackages = emptySet(),
            apps = listOf(app),
            risks = emptyList(),
            warnings = emptyList(),
            showSensitive = false,
        )

        val json = files.json.readText()
        val markdown = files.markdown.readText()
        assertFalse(json.contains("private shopping"))
        assertFalse(json.contains("ABCDEF123456"))
        assertTrue(json.contains("****3456"))
        assertTrue(json.contains("\"valueSha256\": \"def\""))
        assertTrue(markdown.contains("提示词字段"))
        assertTrue(files.inventory.readText().contains("com.example\t\t1\t10123\tno\tcompleted"))
    }

    @Test
    fun `non llm details are collapsed unless all models are requested`() {
        val app = AppScan(
            packageName = "com.example",
            versionCode = 1,
            uid = 10123,
            isSystem = false,
            installer = null,
            apkPaths = listOf("/data/app/base.apk"),
            modelArtifacts = listOf(
                ModelArtifact(
                    format = "TFLite/LiteRT",
                    category = ModelCategory.VISION,
                    container = "APK",
                    path = "/data/app/base.apk!/assets/segmenter.tflite",
                    sizeBytes = 1024,
                    confidence = Confidence.OBSERVED,
                )
            ),
        )
        val risk = RiskFinding(
            packageName = "com.example",
            level = RiskLevel.INFO,
            title = "发现其他端侧模型或配置线索",
            rationale = "test",
            evidence = listOf("1 个模型文件候选"),
        )
        val packageRecord = PackageRecord("com.example", "/data/app/base.apk", 1, 10123, false)
        val device = DeviceInfo(
            serial = "serial",
            state = "device",
            manufacturer = "test",
            brand = "test",
            model = "test",
            product = "test",
            androidRelease = "16",
            sdk = "36",
            fingerprint = "test",
            abi = "arm64-v8a",
        )

        val compact = ReportWriter.write(
            outputDir = Files.createTempDirectory("lumen-compact-").toFile(),
            device = device,
            packages = listOf(packageRecord),
            scannedPackages = 1,
            failedPackages = emptySet(),
            apps = listOf(app),
            risks = listOf(risk),
            warnings = emptyList(),
            showSensitive = false,
            showAllModels = false,
        )
        val expanded = ReportWriter.write(
            outputDir = Files.createTempDirectory("lumen-expanded-").toFile(),
            device = device,
            packages = listOf(packageRecord),
            scannedPackages = 1,
            failedPackages = emptySet(),
            apps = listOf(app),
            risks = listOf(risk),
            warnings = emptyList(),
            showSensitive = false,
            showAllModels = true,
        )

        assertFalse(compact.markdown.readText().contains("segmenter.tflite"))
        assertTrue(expanded.markdown.readText().contains("segmenter.tflite"))
    }

    @Test
    fun `ios report uses ios system label and jailbreak blind spots`() {
        val files = ReportWriter.write(
            outputDir = Files.createTempDirectory("lumen-ios-report-").toFile(),
            device = DeviceInfo(
                serial = "ios-root@127.0.0.1:2222",
                state = "device",
                manufacturer = "Apple",
                brand = "Apple",
                model = "iPad7,11",
                product = "iOS/iPadOS",
                androidRelease = "18.5",
                sdk = "22F76",
                fingerprint = "jailbroken-over-ssh",
                abi = "arm64",
                platform = "iOS",
            ),
            packages = emptyList(),
            scannedPackages = 0,
            failedPackages = emptySet(),
            apps = emptyList(),
            risks = emptyList(),
            warnings = emptyList(),
            showSensitive = false,
        )

        val markdown = files.markdown.readText()
        assertTrue(markdown.contains("iOS 18.5 (22F76)"))
        assertTrue(markdown.contains("root SSH"))
        assertTrue(markdown.contains("Keychain"))
        assertFalse(markdown.contains("普通 ADB shell 不能读取"))
    }
}
