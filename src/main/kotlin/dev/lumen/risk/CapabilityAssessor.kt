package dev.lumen.risk

import dev.lumen.AppScan
import dev.lumen.CapabilityStage
import dev.lumen.CapabilityVerdict
import dev.lumen.Confidence
import dev.lumen.ModelCategory
import dev.lumen.SignalKind
import dev.lumen.model.BinaryScanner

/**
 * Places an app on the provisioning path for an on-device LLM:
 *
 *   code present → configured (runtime config/flags) → provisioned (files staged) → weights on disk
 *
 * Every step lists the concrete evidence behind it so the verdict is auditable.
 */
object CapabilityAssessor {
    private const val MIN_LLM_WEIGHT_BYTES = 20L * 1024 * 1024

    private val CODE_CONTAINERS = setOf("BUNDLE", "APK", "APK_NATIVE")

    fun assess(app: AppScan): CapabilityVerdict {
        val chain = mutableListOf<String>()
        var stage = CapabilityStage.NONE

        val codeEvidence = app.binaryEvidence.filter { it.container in CODE_CONTAINERS }
        val llmBinaries = codeEvidence.filter(BinaryScanner::isLlmCapable)
        val codeKinds = codeEvidence.flatMap { it.signals }.groupBy { it.kind }
        if (llmBinaries.isNotEmpty()) {
            stage = CapabilityStage.CODE_PRESENT
            chain += "代码层：${llmBinaries.size} 个二进制同时包含 LLM 运行时/加载链路/分词器等多类符号（${
                llmBinaries.joinToString { it.path.substringAfterLast('/') }
            }）"
            codeKinds[SignalKind.MODEL_FAMILY]?.let { hits ->
                chain += "模型家族：${hits.map { it.pattern.substringAfter(':') }.distinctBy(String::lowercase).take(8).joinToString()}"
            }
            codeKinds[SignalKind.REMOTE_MODEL]?.let { hits ->
                chain += "内置远程模型地址 ${hits.size} 个：${hits.take(4).joinToString { it.pattern.substringAfter(':') }}"
            }
            codeKinds[SignalKind.LORA]?.let { chain += "LoRA 适配器加载能力：${it.size} 条符号" }
            codeKinds[SignalKind.BUSINESS]?.let { hits ->
                chain += "业务封装类：${hits.map { it.pattern.substringAfter(':') }.distinct().take(6).joinToString()}"
            }
            codeKinds[SignalKind.RAW_TEXT_REPORT]?.let { hits ->
                chain += "原始文本上报字段：${hits.map { it.pattern.substringAfter(':') }.distinct().take(4).joinToString()}（只说明存在该配置项）"
            }
        }

        val dataEvidence = app.binaryEvidence.filter { it.container !in CODE_CONTAINERS }
        val dataKinds = dataEvidence.flatMap { it.signals }.map { it.kind }.toSet()
        val runtimeConfigured = dataEvidence.filter { evidence ->
            val kinds = evidence.kinds
            SignalKind.REMOTE_MODEL in kinds || SignalKind.FEATURE_FLAG in kinds ||
                (SignalKind.LLM_LOADER in kinds && kinds.size >= 2)
        }
        if (runtimeConfigured.isNotEmpty()) {
            stage = maxOf(stage, CapabilityStage.CONFIGURED, compareBy { it.rank })
            chain += "运行时配置：数据容器内 ${runtimeConfigured.size} 个文件含 LLM 下载地址、开关或加载字段（${
                runtimeConfigured.take(4).joinToString { it.path.substringAfterLast('/') }
            }）"
            enabledFlags(app).takeIf { it.isNotEmpty() }?.let { chain += "开关取值：${it.take(6).joinToString()}" }
        }

        val llmConfigs = app.configArtifacts.filter { it.llmCandidate }
        val llmModels = app.modelArtifacts.filter { it.category == ModelCategory.LLM && it.confidence == Confidence.OBSERVED }
        val staged = app.modelArtifacts.filter { it.container !in CODE_CONTAINERS && it.category in setOf(ModelCategory.LLM, ModelCategory.INTENT) } +
            app.modelArtifacts.filter { it.format.startsWith("压缩包") || it.format.startsWith("下载代码") }
        if (llmConfigs.isNotEmpty() || staged.isNotEmpty() ||
            app.weakClues.any { it.kind == "non-empty-model-directory" }
        ) {
            stage = maxOf(stage, CapabilityStage.PROVISIONED, compareBy { it.rank })
            if (llmConfigs.isNotEmpty()) chain += "落地配置：${llmConfigs.size} 个 LLM 配置文件（${llmConfigs.take(3).joinToString { it.path.substringAfterLast('/') }}）"
            if (staged.isNotEmpty()) chain += "落地文件：${staged.distinctBy { it.path }.take(5).joinToString { "${it.path.substringAfterLast('/')}（${it.format}）" }}"
        }

        val weights = llmModels.filter { (it.sizeBytes ?: 0) >= MIN_LLM_WEIGHT_BYTES }
        if (weights.isNotEmpty()) {
            stage = CapabilityStage.WEIGHTS_ON_DISK
            chain += "权重：${weights.joinToString { "${it.path.substringAfterLast('/')} ${(it.sizeBytes ?: 0) / 1024 / 1024} MiB" }}"
        }

        val isLlm = llmBinaries.isNotEmpty() || llmConfigs.isNotEmpty() || llmModels.isNotEmpty() ||
            (SignalKind.REMOTE_MODEL in dataKinds && SignalKind.LLM_LOADER in dataKinds)

        val summary = when (stage) {
            CapabilityStage.NONE -> "没有发现 LLM 能力线索"
            CapabilityStage.CODE_PRESENT -> "应用代码内置端侧 LLM 推理能力，但当前数据容器中未见运行时下发的 LLM 配置或模型文件"
            CapabilityStage.CONFIGURED -> "应用代码内置端侧 LLM 能力，且数据容器中存在 LLM 相关的运行时配置；尚未见到落地的模型文件"
            CapabilityStage.PROVISIONED -> "应用已在本地暂存 LLM 相关配置、压缩包或模型目录"
            CapabilityStage.WEIGHTS_ON_DISK -> "本地存在可识别的 LLM 权重文件"
        }
        return CapabilityVerdict(stage = stage, isLlm = isLlm, summary = summary, chain = chain)
    }

    private val FLAG_VALUE = Regex(
        """"?([A-Za-z0-9_]*(?:LLM|Llm|llm)[A-Za-z0-9_]*)"?\s*[:=]\s*"?(true|false|yes|no|on|off|[01])\b""",
    )

    /** Flag name/value pairs found in data-container samples, e.g. `enableTaoLiveLLM=false`. */
    fun enabledFlags(app: AppScan): List<String> = app.binaryEvidence
        .filter { it.container !in CODE_CONTAINERS }
        .flatMap { it.signals }
        .flatMap { signal -> FLAG_VALUE.findAll(signal.sample).map { "${it.groupValues[1]}=${it.groupValues[2]}" }.toList() }
        .distinct()
}
