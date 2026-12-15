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
    fun `non llm details are summarized without expanding full sections`() {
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
        )

        assertFalse(compact.markdown.readText().contains("segmenter.tflite"))
        assertTrue(compact.markdown.readText().contains("com.example"))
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
        )

        val markdown = files.markdown.readText()
        assertTrue(markdown.contains("iOS 18.5 (22F76)"))
        assertTrue(markdown.contains("root SSH"))
        assertTrue(markdown.contains("Keychain"))
        assertFalse(markdown.contains("普通 ADB shell 不能读取"))
    }

    @Test
    fun `llm report includes privacy-safe submission snippet without serial uid or prompt hashes`() {
        val app = AppScan(
            packageName = "com.example.ai",
            versionCode = 2026,
            uid = 10123,
            isSystem = false,
            installer = "com.android.vending",
            apkPaths = listOf("/data/app/base.apk"),
            displayName = "示例助手",
            modelArtifacts = listOf(
                ModelArtifact(
                    format = "MNN",
                    category = ModelCategory.LLM,
                    container = "APK",
                    path = "/data/app/base.apk!/assets/qwen.mnn",
                    sizeBytes = 4096,
                    confidence = Confidence.OBSERVED,
                )
            ),
            runtimeArtifacts = listOf(
                dev.lumen.RuntimeArtifact(
                    family = "MNN",
                    container = "APK",
                    path = "/data/app/base.apk!/lib/arm64-v8a/libMNN.so",
                    evidence = "libMNN.so",
                )
            ),
            configArtifacts = listOf(
                ConfigArtifact(
                    container = "external-storage",
                    path = "/sdcard/Android/data/com.example.ai/files/llm.json",
                    sizeBytes = 64,
                    sha256 = "abc",
                    llmCandidate = true,
                    referencesModel = true,
                    embeddedModel = true,
                    modelFields = listOf("$.llm_model"),
                    promptFields = listOf(
                        PromptEvidence(
                            field = "$.system_prompt",
                            valueLength = 12,
                            valueSha256 = "secret_prompt_hash_def",
                        )
                    ),
                )
            ),
            verdict = dev.lumen.CapabilityVerdict(
                stage = dev.lumen.CapabilityStage.WEIGHTS_ON_DISK,
                isLlm = true,
                summary = "权重已落地",
                chain = listOf("MNN"),
            ),
        )
        val files = ReportWriter.write(
            outputDir = Files.createTempDirectory("lumen-snippet-").toFile(),
            device = DeviceInfo(
                serial = "ABCDEF123456",
                state = "device",
                manufacturer = "vivo",
                brand = "vivo",
                model = "V2465A",
                product = "V2465A",
                androidRelease = "16",
                sdk = "36",
                fingerprint = "secret-fingerprint",
                abi = "arm64-v8a",
            ),
            packages = listOf(PackageRecord("com.example.ai", "/data/app/base.apk", 2026, 10123, false)),
            scannedPackages = 1,
            failedPackages = emptySet(),
            apps = listOf(app),
            risks = emptyList(),
            warnings = emptyList(),
        )

        val snippet = ReportWriter.desensitizedSnippet(files.report, app)
        assertTrue(snippet.contains("示例助手 (`com.example.ai`) · 版本 `2026`"))
        assertTrue(snippet.contains("Android 16 (`arm64-v8a`)"))
        assertTrue(snippet.contains("证据阶段：本地存在可用权重"))
        assertTrue(snippet.contains("模型格式：MNN"))
        assertTrue(snippet.contains("推理框架：MNN"))
        assertFalse(snippet.contains("ABCDEF123456"))
        assertFalse(snippet.contains("****3456"))
        assertFalse(snippet.contains("10123"))
        assertFalse(snippet.contains("secret_prompt_hash_def"))
        assertFalse(snippet.contains("secret-fingerprint"))
        assertFalse(snippet.contains("/sdcard/"))

        val markdown = files.markdown.readText()
        assertTrue(markdown.contains("<summary>📣 一键脱敏上报片段"))
        assertTrue(markdown.contains("issues/new?template=app_sighting.yml"))
    }
}
