package dev.lumen

const val SCHEMA_VERSION = 2
const val TOOL_VERSION = "0.2.1"

data class DeviceLine(
    val serial: String,
    val state: String,
    val model: String = "",
    val product: String = "",
)

data class DeviceInfo(
    val serial: String,
    val state: String,
    val manufacturer: String,
    val brand: String,
    val model: String,
    val product: String,
    val androidRelease: String,
    val sdk: String,
    val fingerprint: String,
    val abi: String,
    val platform: String = "Android",
) {
    val displayName: String
        get() = listOf(manufacturer, model).filter { it.isNotBlank() }.joinToString(" ")
}

data class PackageRecord(
    val packageName: String,
    val baseApkPath: String,
    val versionCode: Long?,
    val uid: Long?,
    val isSystem: Boolean,
)

data class PackageMeta(
    val flags: String = "",
    val appId: String = "",
    val versionCode: Long? = null,
    val installer: String? = null,
    val permissions: Set<String> = emptySet(),
    val sharedUser: String? = null,
) {
    val isSystem: Boolean get() = flags.contains("SYSTEM")
}

enum class ModelCategory(val label: String) {
    LLM("大语言模型"),
    INTENT("意图/推荐模型"),
    VISION("视觉模型"),
    AUDIO("语音模型"),
    OCR("OCR 模型"),
    GENERAL("通用机器学习模型"),
    UNKNOWN("未知模型"),
}

enum class Confidence {
    OBSERVED,
    CORRELATED,
    INFERRED,
}

data class ModelArtifact(
    val format: String,
    val category: ModelCategory,
    val container: String,
    val path: String,
    val sizeBytes: Long?,
    val sha256: String? = null,
    val confidence: Confidence = Confidence.OBSERVED,
    val evidence: List<String> = emptyList(),
)

data class RuntimeArtifact(
    val family: String,
    val container: String,
    val path: String,
    val evidence: String,
)

/**
 * A capability signal extracted from an application binary (Mach-O / ELF / .so)
 * or a plain-text resource. These prove that LLM code paths are *compiled in*,
 * independent of whether model weights are currently on disk.
 */
enum class SignalKind(val label: String) {
    LLM_RUNTIME("LLM 推理运行时符号"),
    LLM_LOADER("LLM 加载链路符号"),
    MODEL_FAMILY("大模型家族名称"),
    RERANKER("重排/检索模型符号"),
    LORA("LoRA 适配器符号"),
    TOKENIZER("分词器/模板符号"),
    PROMPT("提示词/对话模板"),
    REMOTE_MODEL("远程模型下载地址"),
    FEATURE_FLAG("LLM 功能开关"),
    BUSINESS("业务 LLM 封装类"),
    RAW_TEXT_REPORT("原始文本上报配置"),
    INTENT("用户意图/推荐符号"),
}

data class BinarySignal(
    val kind: SignalKind,
    val pattern: String,
    val sample: String,
    val offset: Long? = null,
)

/**
 * Evidence of LLM capability inside one binary or text resource of an app.
 */
data class BinaryEvidence(
    val container: String,
    val path: String,
    val sizeBytes: Long?,
    val sha256: String? = null,
    val signals: List<BinarySignal>,
) {
    val kinds: Set<SignalKind> get() = signals.mapTo(linkedSetOf()) { it.kind }
}

/**
 * Where an on-device LLM sits on the provisioning→execution path. LUMEN never
 * claims execution; the strongest observable state is that weights are staged.
 */
enum class CapabilityStage(val label: String, val rank: Int) {
    NONE("无线索", 0),
    CODE_PRESENT("代码内置能力", 1),
    CONFIGURED("已配置下载源/开关", 2),
    PROVISIONED("已下载/暂存模型文件", 3),
    WEIGHTS_ON_DISK("本地存在可用权重", 4),
}

data class CapabilityVerdict(
    val stage: CapabilityStage,
    val isLlm: Boolean,
    val summary: String,
    val chain: List<String>,
)

data class WeakClue(
    val kind: String,
    val path: String,
    val reason: String,
)

data class PromptEvidence(
    val field: String,
    val valueLength: Int,
    val valueSha256: String,
)

data class ConfigArtifact(
    val container: String,
    val path: String,
    val sizeBytes: Long?,
    val sha256: String,
    val llmCandidate: Boolean,
    val referencesModel: Boolean,
    val embeddedModel: Boolean,
    val modelFields: List<String>,
    val promptFields: List<PromptEvidence>,
)

data class BackgroundCapability(
    val kind: String,
    val source: String,
)

data class AppScan(
    val packageName: String,
    val versionCode: Long?,
    val uid: Long?,
    val isSystem: Boolean,
    val sharedUser: String? = null,
    val installer: String?,
    val apkPaths: List<String>,
    val permissions: List<String> = emptyList(),
    val modelArtifacts: List<ModelArtifact> = emptyList(),
    val runtimeArtifacts: List<RuntimeArtifact> = emptyList(),
    val configArtifacts: List<ConfigArtifact> = emptyList(),
    val weakClues: List<WeakClue> = emptyList(),
    val backgroundCapabilities: List<BackgroundCapability> = emptyList(),
    val warnings: List<String> = emptyList(),
    val binaryEvidence: List<BinaryEvidence> = emptyList(),
    val coverage: ScanCoverage? = null,
    val verdict: CapabilityVerdict? = null,
    val displayName: String? = null,
) {
    /** Diagnostic-only rows still appear in reports, but do not count as a finding. */
    val hasScanClues: Boolean
        get() = modelArtifacts.isNotEmpty() || runtimeArtifacts.isNotEmpty() || configArtifacts.isNotEmpty() ||
            weakClues.isNotEmpty() || binaryEvidence.isNotEmpty() || verdict?.isLlm == true

    val hasLlmEvidence: Boolean
        get() = modelArtifacts.any { it.category == ModelCategory.LLM } ||
            configArtifacts.any { it.llmCandidate } ||
            verdict?.isLlm == true
}

/** What a deep scan actually looked at, so "nothing found" is auditable. */
data class ScanCoverage(
    val binariesScanned: Int = 0,
    val binaryBytes: Long = 0,
    val dataFilesScanned: Int = 0,
    val dataBytes: Long = 0,
    val dataFilesSkipped: Int = 0,
    val largeFilesProbed: Int = 0,
    val archivesListed: Int = 0,
    val notes: List<String> = emptyList(),
)

enum class RiskLevel {
    REVIEW,
    INFO,
}

data class RiskFinding(
    val packageName: String,
    val level: RiskLevel,
    val title: String,
    val rationale: String,
    val evidence: List<String>,
)

data class ScanMetadata(
    val tool: String = "LUMEN",
    val toolVersion: String = TOOL_VERSION,
    val schemaVersion: Int = SCHEMA_VERSION,
    val referenceTool: String = "NOIR reference patterns",
    val generatedAt: String,
)

data class ScanReport(
    val metadata: ScanMetadata,
    val device: DeviceInfo,
    val scannedPackages: Int,
    val failedPackages: Int,
    val apps: List<AppScan>,
    val risks: List<RiskFinding>,
    val blindSpots: List<String>,
    val warnings: List<String>,
)
