package dev.lumen.risk

import dev.lumen.AppScan
import dev.lumen.BackgroundCapability
import dev.lumen.Confidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.RiskLevel
import dev.lumen.RuntimeArtifact
import kotlin.test.Test
import kotlin.test.assertEquals

class RiskPolicyTest {
    @Test
    fun `model plus runtime and background capability becomes review`() {
        val app = AppScan(
            packageName = "com.example",
            versionCode = 1,
            uid = 10123,
            isSystem = false,
            installer = null,
            apkPaths = listOf("/data/app/base.apk"),
            modelArtifacts = listOf(
                ModelArtifact(
                    format = "MNN",
                    category = ModelCategory.LLM,
                    container = "APK",
                    path = "base.apk!/model.mnn",
                    sizeBytes = 1024,
                    confidence = Confidence.OBSERVED,
                )
            ),
            runtimeArtifacts = listOf(
                RuntimeArtifact("MNN", "APK", "base.apk!/libMNN.so", "name")
            ),
            backgroundCapabilities = listOf(
                BackgroundCapability("可获取唤醒锁", "android.permission.WAKE_LOCK")
            ),
        )

        val risk = RiskPolicy.assess(app)
        assertEquals(RiskLevel.REVIEW, risk?.level)
        assertEquals("建议复核：大语言模型与后台能力同时存在", risk?.title)
    }

    @Test
    fun `runtime alone stays informational`() {
        val app = AppScan(
            packageName = "com.example",
            versionCode = 1,
            uid = 10123,
            isSystem = false,
            installer = null,
            apkPaths = listOf("/data/app/base.apk"),
            runtimeArtifacts = listOf(
                RuntimeArtifact("MNN", "APK", "base.apk!/libMNN.so", "name")
            ),
        )

        val risk = RiskPolicy.assess(app)
        assertEquals(RiskLevel.INFO, risk?.level)
    }

    @Test
    fun `inferred ncnn param still produces informational finding`() {
        val app = AppScan(
            packageName = "com.example",
            versionCode = 1,
            uid = 10123,
            isSystem = false,
            installer = null,
            apkPaths = listOf("/data/app/base.apk"),
            modelArtifacts = listOf(
                ModelArtifact(
                    format = "NCNN",
                    category = ModelCategory.VISION,
                    container = "APK",
                    path = "base.apk!/assets/detector.param",
                    sizeBytes = 4096,
                    confidence = Confidence.INFERRED,
                )
            ),
        )

        val risk = RiskPolicy.assess(app)
        assertEquals(RiskLevel.INFO, risk?.level)
        assertEquals("发现推断级模型、运行时或弱目录线索", risk?.title)
    }

    @Test
    fun `general model with background capability stays informational`() {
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
                    path = "base.apk!/assets/segmenter.tflite",
                    sizeBytes = 1024,
                    confidence = Confidence.OBSERVED,
                )
            ),
            backgroundCapabilities = listOf(
                BackgroundCapability("可获取唤醒锁", "android.permission.WAKE_LOCK")
            ),
        )

        val risk = RiskPolicy.assess(app)
        assertEquals(RiskLevel.INFO, risk?.level)
        assertEquals("发现其他端侧模型或配置线索", risk?.title)
    }
}
