package dev.lumen.model

import dev.lumen.Confidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.RuntimeArtifact
import dev.lumen.WeakClue

object ModelDetector {
    private data class ModelRule(
        val format: String,
        val suffixes: List<String>,
        val confidence: Confidence = Confidence.OBSERVED,
    )

    private val MODEL_RULES = listOf(
        ModelRule("MNN", listOf(".mnn.weight", ".mnn")),
        ModelRule("GGUF", listOf(".gguf")),
        ModelRule("Safetensors", listOf(".safetensors")),
        ModelRule("GGML", listOf(".ggml")),
        ModelRule("TFLite/LiteRT", listOf(".tflite", ".lite")),
        ModelRule("Core ML", listOf(".mlmodel", ".mlpackage", ".mlmodelc")),
        ModelRule("ONNX", listOf(".onnx", ".ort")),
        ModelRule("ExecuTorch", listOf(".pte", ".ptl")),
        ModelRule("TensorFlow Lite Task", listOf(".task")),
        ModelRule("RKNN", listOf(".rknn")),
        ModelRule("Tengine", listOf(".tmfile")),
        ModelRule("Paddle", listOf(".pdmodel", ".pdiparams")),
        ModelRule("NCNN", listOf(".param"), Confidence.INFERRED),
        ModelRule("MNN MindIR", listOf(".mindir")),
        ModelRule("Neural Network Binary", listOf(".nb")),
        ModelRule("Qualcomm DLC", listOf(".dlc")),
    )

    private val RUNTIMES = linkedMapOf(
        "MNN" to listOf("libmnn", "mnnkit", "mnn_jsi", "mnnqjs", "mnn.zip"),
        "TensorFlow Lite" to listOf("tensorflowlite", "libtflite", "tflite_jni"),
        "ONNX Runtime" to listOf("onnxruntime"),
        "NCNN" to listOf("libncnn", "ncnn"),
        "ExecuTorch" to listOf("executorch"),
        "PyTorch Mobile" to listOf("pytorch_jni", "libtorch"),
        "Qualcomm QNN" to listOf("libqnn", "qnn"),
        "SNPE" to listOf("libsnpe", "snpe"),
        "OpenVINO" to listOf("openvino"),
        "llama.cpp/ggml" to listOf("libllama", "libggml", "gguf"),
    )

    fun fromApkEntry(
        apkPath: String,
        entryPath: String,
        sizeBytes: Long?,
    ): ModelArtifact? {
        val lower = entryPath.lowercase()
        if (lower.endsWith("/")) return null
        if (sizeBytes != null && sizeBytes < 256) return null
        val rule = MODEL_RULES.firstOrNull { rule -> rule.suffixes.any(lower::endsWith) }
            ?: return null
        val category = categoryFor(entryPath, rule.format)
        return ModelArtifact(
            format = rule.format,
            category = category,
            container = "APK",
            path = "${apkPath}!/${entryPath}",
            sizeBytes = sizeBytes,
            confidence = rule.confidence,
            evidence = listOf(
                "APK 条目名称匹配 ${rule.format} 文件后缀",
                "类别根据路径关键词推断为 ${category.label}",
            ),
        )
    }

    fun runtimeFromApkEntry(
        apkPath: String,
        entryPath: String,
    ): RuntimeArtifact? =
        runtimeFromPath("APK", "${apkPath}!/${entryPath}")

    fun runtimeFromPath(
        container: String,
        path: String,
    ): RuntimeArtifact? {
        val lower = path.lowercase()
        for ((family, hints) in RUNTIMES) {
            if (hints.any(lower::contains)) {
                return RuntimeArtifact(
                    family = family,
                    container = container,
                    path = path,
                    evidence = "路径名称包含 $family 运行时特征",
                )
            }
        }
        return null
    }

    fun externalModel(path: String, sizeBytes: Long?): ModelArtifact? =
        sourcedModel("external-storage", path, sizeBytes)

    fun sourcedModel(
        container: String,
        path: String,
        sizeBytes: Long?,
    ): ModelArtifact? {
        val lower = path.lowercase()
        val rule = MODEL_RULES.firstOrNull { rule -> rule.suffixes.any(lower::endsWith) }
            ?: return null
        if (sizeBytes != null && sizeBytes < 256) return null
        val category = categoryFor(path, rule.format)
        return ModelArtifact(
            format = rule.format,
            category = category,
            container = container,
            path = path,
            sizeBytes = sizeBytes,
            confidence = rule.confidence,
            evidence = listOf(
                "可读取路径的文件名称匹配 ${rule.format} 后缀",
                "类别根据路径关键词推断为 ${category.label}",
            ),
        )
    }

    fun weakDirectory(path: String): WeakClue? {
        val name = path.trimEnd('/').substringAfterLast('/').lowercase()
        if (!listOf("mnn", "llm", "qwen", "rerank", "userintent").any(name::contains)) {
            return null
        }
        return WeakClue(
            kind = "directory-name",
            path = path,
            reason = "目录名称包含模型或意图关键词，但目录本身不能证明其中存在模型文件",
        )
    }

    fun categoryFor(path: String, format: String? = null): ModelCategory {
        val lower = path.lowercase()
        val tokens = lower.split(Regex("[^a-z0-9]+")).filter(String::isNotBlank).toSet()
        return when {
            format in setOf("GGUF", "Safetensors", "GGML") ->
                ModelCategory.LLM
            tokens.any { it in setOf("qwen", "llama", "gemma", "phi", "mistral", "mixtral") } ||
                lower.contains("phi-") -> ModelCategory.LLM
            tokens.any {
                it in setOf(
                    "intent", "rerank", "recommend", "recommendation", "rank", "ranker", "ctr",
                )
            } || lower.contains("intent") ->
                ModelCategory.INTENT
            tokens.any { it in setOf("llm", "language") } -> ModelCategory.LLM
            tokens.any { it in setOf("ocr", "textdet", "textrec") } ||
                lower.contains("textdet") || lower.contains("textrec") -> ModelCategory.OCR
            tokens.any { it in setOf("audio", "asr", "tts", "voice", "speech") } ||
                lower.contains("voice") ->
                ModelCategory.AUDIO
            tokens.any { it in setOf("vision", "detect", "detector", "segment", "image", "face", "camera") } ||
                lower.contains("detect") || lower.contains("segment") ->
                ModelCategory.VISION
            else -> ModelCategory.GENERAL
        }
    }
}
