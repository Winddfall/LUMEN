package dev.lumen.model

import dev.lumen.ModelCategory
import dev.lumen.Confidence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class ModelDetectorTest {
    @Test
    fun `detects mnn weights with llm category`() {
        val artifact = ModelDetector.fromApkEntry(
            apkPath = "/data/app/base.apk",
            entryPath = "assets/qwen/llm.mnn.weight",
            sizeBytes = 512_000_000,
        )

        assertNotNull(artifact)
        assertEquals("MNN", artifact.format)
        assertEquals(ModelCategory.LLM, artifact.category)
    }

    @Test
    fun `does not classify arbitrary bin files`() {
        assertNull(
            ModelDetector.fromApkEntry(
                apkPath = "/data/app/base.apk",
                entryPath = "assets/font.bin",
                sizeBytes = 10_000,
            )
        )
    }

    @Test
    fun `detects nested runtime archive as runtime not model`() {
        val runtime = ModelDetector.runtimeFromApkEntry(
            apkPath = "/data/app/base.apk",
            entryPath = "assets/MNN.zip",
        )
        assertNotNull(runtime)
        assertEquals("MNN", runtime.family)
    }

    @Test
    fun `normal qwen ui text is not a model file`() {
        assertNull(
            ModelDetector.externalModel(
                path = "/sdcard/Android/data/com.example/cache/qwen_entrance_tips.json",
                sizeBytes = 2_000,
            )
        )
    }

    @Test
    fun `detects home mnn as a weak directory clue`() {
        val clue = ModelDetector.weakDirectory(
            "/sdcard/Android/data/com.taobao.taobao/files/homeMnn"
        )

        assertNotNull(clue)
        assertEquals("directory-name", clue.kind)
    }

    @Test
    fun `ctrl substring is not classified as click through rate model`() {
        assertEquals(
            ModelCategory.AUDIO,
            ModelDetector.categoryFor("/assets/voices/ddspganV2_ctrl.mnn"),
        )
    }

    @Test
    fun `supports common model formats and marks ncnn params as inferred`() {
        val cases = mapOf(
            "model.gguf" to "GGUF",
            "model.onnx" to "ONNX",
            "model.tflite" to "TFLite/LiteRT",
            "model.pte" to "ExecuTorch",
            "model.rknn" to "RKNN",
            "model.pdmodel" to "Paddle",
        )
        cases.forEach { (name, format) ->
            val artifact = ModelDetector.fromApkEntry(
                apkPath = "/data/app/base.apk",
                entryPath = "assets/$name",
                sizeBytes = 4096,
            )
            assertNotNull(artifact)
            assertEquals(format, artifact.format)
            assertEquals(Confidence.OBSERVED, artifact.confidence)
        }

        val ncnn = ModelDetector.fromApkEntry(
            apkPath = "/data/app/base.apk",
            entryPath = "assets/detector.param",
            sizeBytes = 4096,
        )
        assertEquals(Confidence.INFERRED, ncnn?.confidence)
    }

    @Test
    fun `gguf and safetensors are classified as llm weights`() {
        assertEquals(
            ModelCategory.LLM,
            ModelDetector.categoryFor("/models/q4.gguf", "GGUF"),
        )
        assertEquals(
            ModelCategory.LLM,
            ModelDetector.categoryFor("/models/weights.safetensors", "Safetensors"),
        )
    }

    @Test
    fun `core ml model and compiled model directory are recognized`() {
        assertEquals("Core ML", ModelDetector.sourcedModel("IOS_DATA", "/models/Vision.mlmodel", 2048)?.format)
        assertEquals("Core ML", ModelDetector.sourcedModel("IOS_DATA", "/models/Vision.mlmodelc", null)?.format)
    }
}
