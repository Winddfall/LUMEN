package dev.lumen.risk

import dev.lumen.AppScan
import dev.lumen.CapabilityStage
import dev.lumen.Confidence
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel

object RiskPolicy {
    fun assess(app: AppScan): RiskFinding? {
        val embeddedConfig = app.configArtifacts.filter { it.embeddedModel }
        val referencedConfig = app.configArtifacts.filter { it.referencesModel }
        val llmConfig = app.configArtifacts.filter { it.llmCandidate }
        val configModels = app.configArtifacts.filter { it.embeddedModel || it.referencesModel }
        val strongModels = app.modelArtifacts.filter { it.confidence == Confidence.OBSERVED }
        val llmModels = strongModels.filter { it.category == dev.lumen.ModelCategory.LLM }
        val hasModel = strongModels.isNotEmpty() || configModels.isNotEmpty()
        val hasLlm = llmModels.isNotEmpty() || llmConfig.isNotEmpty()
        val hasRuntime = app.runtimeArtifacts.isNotEmpty()
        val background = app.backgroundCapabilities
        val prompt = app.configArtifacts.flatMap { it.promptFields }

        val verdict = app.verdict
        val hasBinary = app.binaryEvidence.isNotEmpty()
        if (!hasModel && !hasRuntime && app.modelArtifacts.isEmpty() &&
            app.configArtifacts.isEmpty() && app.weakClues.isEmpty() && !hasBinary
        ) {
            return null
        }

        val evidence = buildList {
            if (verdict != null && verdict.stage != CapabilityStage.NONE) {
                add("证据链阶段：${verdict.stage.label}")
                addAll(verdict.chain)
            }
            if (strongModels.isNotEmpty()) {
                add("${strongModels.size} 个模型文件候选")
            }
            if (llmModels.isNotEmpty()) {
                add("${llmModels.size} 个 LLM 权重候选")
            }
            if (llmConfig.isNotEmpty()) {
                add("${llmConfig.size} 个配置引用 LLM")
            }
            val inferredModels = app.modelArtifacts.filter { it.confidence == Confidence.INFERRED }
            if (inferredModels.isNotEmpty()) {
                add("${inferredModels.size} 个推断级模型格式线索")
            }
            if (embeddedConfig.isNotEmpty()) {
                add("${embeddedConfig.size} 个配置包含内嵌权重")
            }
            if (referencedConfig.isNotEmpty()) {
                add("${referencedConfig.size} 个配置引用模型路径")
            }
            if (hasRuntime) {
                add("推理运行时：${app.runtimeArtifacts.map { it.family }.distinct().joinToString()}")
            }
            if (background.isNotEmpty()) {
                add("后台能力：${background.joinToString { it.kind }}")
            }
            if (prompt.isNotEmpty()) {
                add("配置中发现 ${prompt.size} 个提示词字段")
            }
            if (app.weakClues.isNotEmpty()) {
                add("${app.weakClues.size} 个弱目录线索")
            }
            if (app.sharedUser != null) {
                add("共享 UID：${app.sharedUser}")
            }
        }

        val stage = verdict?.stage ?: CapabilityStage.NONE
        return when {
            verdict?.isLlm == true && stage.rank >= CapabilityStage.PROVISIONED.rank -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.REVIEW,
                title = "建议复核：本地已暂存大语言模型资产（${stage.label}）",
                rationale = "应用代码具备端侧 LLM 能力，且数据容器中已有对应的模型、压缩包或配置。这说明模型已下发到本机，仍不能证明它正在运行或导致发热。",
                evidence = evidence,
            )
            verdict?.isLlm == true && stage == CapabilityStage.CONFIGURED -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.REVIEW,
                title = "建议复核：内置端侧 LLM 能力且存在运行时下发配置",
                rationale = "二进制中有完整的 LLM 推理链路，数据容器中也有 LLM 下载地址或开关。模型文件当前不在本地，可能尚未下载、已被清理，或功能未对该账号开启。",
                evidence = evidence,
            )
            verdict?.isLlm == true && stage == CapabilityStage.CODE_PRESENT && !hasLlm -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.INFO,
                title = "应用内置端侧 LLM 推理能力（未见模型下发）",
                rationale = "这是部署意图的强静态证据：推理引擎、模型加载、分词器和下载逻辑都已编译进应用。当前设备上没有找到下发的模型或配置，因此不能说明模型已在本机使用。",
                evidence = evidence,
            )
            hasLlm && (hasRuntime || background.isNotEmpty()) -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.REVIEW,
                title = "建议复核：大语言模型与后台能力同时存在",
                rationale = "这是静态关联线索，说明应用具备 LLM 模型和后台执行条件；没有证明模型当前运行或产生异常资源消耗。",
                evidence = evidence,
            )
            hasLlm -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.INFO,
                title = "发现大语言模型资产线索",
                rationale = "发现 LLM 权重或配置引用，但没有足够证据证明它当前被加载或执行。",
                evidence = evidence,
            )
            hasModel || prompt.isNotEmpty() -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.INFO,
                title = "发现其他端侧模型或配置线索",
                rationale = "这里是非 LLM 模型或配置证据，不代表它被调用、持续运行或与发热有关。",
                evidence = evidence,
            )
            hasRuntime || app.modelArtifacts.isNotEmpty() || app.weakClues.isNotEmpty() || hasBinary -> RiskFinding(
                packageName = app.packageName,
                level = RiskLevel.INFO,
                title = "发现推断级模型、运行时或弱目录线索",
                rationale = "运行时、格式参数和目录名只能说明应用具备相关组件，不能证明存在或加载了模型。",
                evidence = evidence,
            )
            else -> null
        }
    }
}
