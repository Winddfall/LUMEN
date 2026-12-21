package dev.lumen.report

import com.google.gson.GsonBuilder
import dev.lumen.AppScan
import dev.lumen.DeviceInfo
import dev.lumen.PackageRecord
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel
import dev.lumen.ScanMetadata
import dev.lumen.ScanReport
import dev.lumen.TOOL_VERSION
import java.io.File
import java.time.OffsetDateTime

data class ReportFiles(
    val report: ScanReport,
    val json: File,
    val markdown: File,
    val blindSpots: File,
    val inventory: File,
)

object ReportWriter {
    private val gson = GsonBuilder().setPrettyPrinting().create()

    fun write(
        outputDir: File,
        device: DeviceInfo,
        packages: List<PackageRecord>,
        scannedPackages: Int,
        failedPackages: Set<String>,
        apps: List<AppScan>,
        risks: List<RiskFinding>,
        warnings: List<String>,
    ): ReportFiles {
        outputDir.mkdirs()
        val blindSpots = blindSpotsFor(device.platform)
        val report = ScanReport(
            metadata = ScanMetadata(
                toolVersion = TOOL_VERSION,
                generatedAt = OffsetDateTime.now().toString(),
            ),
            device = device.copy(serial = maskSerial(device.serial)),
            scannedPackages = scannedPackages,
            failedPackages = failedPackages.size,
            apps = apps,
            risks = risks,
            blindSpots = blindSpots,
            warnings = warnings,
        )

        val jsonFile = File(outputDir, "report.json").apply {
            writeText(gson.toJson(report) + "\n")
        }
        val markdownFile = File(outputDir, "report.md").apply {
            writeText(markdown(report, failedPackages))
        }
        val blindSpotFile = File(outputDir, "blind-spots.md").apply {
            writeText(
                buildString {
                    appendLine("# LUMEN 扫描盲区")
                    appendLine()
                    blindSpots.forEach { appendLine("- $it") }
                }
            )
        }
        val inventoryFile = File(outputDir, "inventory.tsv").apply {
            writeText(
                buildString {
                    appendLine("package\tname\tversionCode\tuid\tsystem\tscanStatus")
                    packages.forEach { pkg ->
                        val status = if (pkg.packageName in failedPackages) "failed" else "completed"
                        appendLine(
                            listOf(
                                pkg.packageName,
                                apps.firstOrNull { it.packageName == pkg.packageName }?.displayName.orEmpty(),
                                pkg.versionCode?.toString() ?: "",
                                pkg.uid?.toString() ?: "",
                                if (pkg.isSystem) "yes" else "no",
                                status,
                            ).joinToString("\t")
                        )
                    }
                }
            )
        }

        return ReportFiles(report, jsonFile, markdownFile, blindSpotFile, inventoryFile)
    }

    private fun markdown(report: ScanReport, failedPackages: Set<String>): String = buildString {
        val reviewCount = report.risks.count { it.level == RiskLevel.REVIEW }
        val android = report.device.platform.equals("Android", ignoreCase = true)
        val withClues = if (android) report.apps.filter { it.hasScanClues } else report.apps
        val (llmApps, otherApps) = withClues.partition { it.hasLlmEvidence }
        val scannedLabel = if (report.device.platform.equals("iOS", ignoreCase = true)) {
            "扫描应用/容器"
        } else {
            "扫描成功"
        }
        appendLine("# LUMEN 端侧模型审计报告")
        appendLine()
        appendLine("> 静态资产和能力不等于运行时行为。本报告不宣称应用正在偷算力或导致发热。")
        appendLine()
        appendLine("## 设备")
        appendLine()
        appendLine("| 字段 | 值 |")
        appendLine("|---|---|")
        appendLine("| 设备 | ${md(report.device.displayName)} |")
        val systemBuild = report.device.sdk.takeIf { it.isNotBlank() }?.let { build ->
            if (report.device.platform.equals("Android", ignoreCase = true)) {
                " (API ${md(build)})"
            } else {
                " (${md(build)})"
            }
        }.orEmpty()
        appendLine("| 系统 | ${md(report.device.platform)} ${md(report.device.androidRelease)}$systemBuild |")
        appendLine("| ABI | `${md(report.device.abi)}` |")
        appendLine("| 扫描时间 | ${md(report.metadata.generatedAt)} |")
        appendLine("| $scannedLabel | ${report.scannedPackages} |")
        appendLine("| 扫描失败 | ${report.failedPackages} |")
        appendLine("| 有关键线索的应用 | ${withClues.size} |")
        appendLine("| LLM 候选应用 | ${llmApps.size} |")
        appendLine("| 建议复核 | $reviewCount |")
        appendLine()

        if (android && failedPackages.isNotEmpty()) {
            appendLine("> ${report.failedPackages} 个应用未完成扫描。下方保留了已读到的线索，失败清单见文末。")
            appendLine()
        }

        appendLine("## 大语言模型候选")
        appendLine()
        if (llmApps.isEmpty()) {
            appendLine("本次可见范围内没有发现达到阈值的 LLM 权重或 LLM 配置引用。")
        } else {
            appendLine("| 等级 | 应用 | 结论 | 依据 |")
            appendLine("|---|---|---|---|")
            llmApps.forEach { app ->
                val risk = report.risks.firstOrNull { it.packageName == app.packageName }
                val title = app.displayName?.takeIf { it.isNotBlank() }?.let { "**${md(it)}**<br>" } ?: ""
                appendLine(
                    "| ${risk?.level ?: RiskLevel.INFO} | $title`${md(app.packageName)}`" +
                        (app.verdict?.let { "<br>${it.stage.label}" } ?: "") + " | " +
                        "${md(risk?.title ?: "发现大语言模型资产线索")} | " +
                        "${md(risk?.evidence.orEmpty().take(6).joinToString("；"))} |"
                )
            }
        }
        appendLine()

        appendLine("## 其他端侧模型")
        appendLine()
        if (otherApps.isEmpty()) {
            appendLine("没有发现其他模型或运行时线索。")
        } else {
            appendLine("| 应用 | 模型格式 | 类别 | 结论 |")
            appendLine("|---|---|---|---|")
            otherApps.forEach { app ->
                val risk = report.risks.firstOrNull { it.packageName == app.packageName }
                val title = app.displayName?.takeIf { it.isNotBlank() }?.let { "**${md(it)}**<br>" } ?: ""
                appendLine(
                    "| $title`${md(app.packageName)}` | " +
                        "${md(app.modelArtifacts.map { it.format }.distinct().joinToString().ifBlank { "运行时/配置" })} | " +
                        "${md(app.modelArtifacts.map { it.category.label }.distinct().joinToString())} | " +
                        "${md(risk?.title ?: "仅信息")} |"
                )
            }
        }
        appendLine()

        if (llmApps.isNotEmpty()) {
            appendLine("## 应用详情")
            llmApps.forEach { appendApp(this, report, it, report.risks.firstOrNull { risk -> risk.packageName == it.packageName }) }
        }

        appendLine()
        appendLine("## 盲区")
        appendLine()
        report.blindSpots.forEach { appendLine("- $it") }

        if (report.warnings.isNotEmpty()) {
            appendLine()
            appendLine("## 扫描警告")
            appendLine()
            report.warnings.forEach { appendLine("- $it") }
        }

        if (android && failedPackages.isNotEmpty()) {
            appendLine()
            appendLine("## 扫描未完成的应用")
            appendLine()
            appendLine("具体原因见 `report.json` 中对应应用的 `warnings`。")
            appendLine()
            val byName = report.apps.associateBy { it.packageName }
            failedPackages.sorted().forEach { pkg ->
                val name = byName[pkg]?.displayName?.takeIf { it.isNotBlank() }
                appendLine("- " + (name?.let { "${md(it)} · " } ?: "") + "`${md(pkg)}`")
            }
        }
    }

    private fun appendApp(builder: StringBuilder, report: ScanReport, app: AppScan, risk: RiskFinding?) {
        builder.appendLine()
        val name = app.displayName?.takeIf { it.isNotBlank() }
        builder.appendLine("### " + (name?.let { "${md(it)} · " } ?: "") + "`${app.packageName}`")
        builder.appendLine()
        builder.appendLine(
            "- 版本：${app.versionCode ?: "未知"} · UID：${app.uid ?: "未知"} · " +
                "共享用户：${app.sharedUser ?: "否"} · " +
                "系统应用：${if (app.isSystem) "是" else "否"} · 安装来源：${app.installer ?: "未知"}"
        )
        if (risk != null) {
            builder.appendLine("- 结论：**${risk.title}** — ${risk.rationale}")
        }
        app.verdict?.takeIf { it.stage != dev.lumen.CapabilityStage.NONE }?.let { verdict ->
            builder.appendLine("- 证据链：")
            builder.appendLine()
            builder.appendLine("  | 阶段 | 状态 |")
            builder.appendLine("  |---|---|")
            dev.lumen.CapabilityStage.entries.filter { it != dev.lumen.CapabilityStage.NONE }.forEach { stage ->
                val mark = if (stage.rank <= verdict.stage.rank) "✅ 已观察到" else "— 未观察到"
                builder.appendLine("  | ${stage.label} | $mark |")
            }
            builder.appendLine()
            builder.appendLine("  ${md(verdict.summary)}")
            verdict.chain.forEach { builder.appendLine("  - ${md(it)}") }
        }
        if (app.binaryEvidence.isNotEmpty()) {
            builder.appendLine("- 二进制/内容符号证据：")
            app.binaryEvidence.forEach { evidence ->
                val capable = if (dev.lumen.model.BinaryScanner.isLlmCapable(evidence)) " · **LLM 能力判定成立**" else ""
                builder.appendLine(
                    "  - `${md(evidence.path)}` · ${evidence.container} · " +
                        "${evidence.sizeBytes?.let { "${it / 1024} KiB" } ?: "大小未知"}" +
                        (evidence.sha256?.let { " · SHA-256 `${it.take(16)}…`" } ?: "") + capable
                )
                evidence.signals.groupBy { it.kind }.forEach { (kind, signals) ->
                    val samples = signals.take(6).joinToString("；") { signal ->
                        "`${md(signal.sample.take(160))}`" + (signal.offset?.let { " @$it" } ?: "")
                    }
                    builder.appendLine("    - ${kind.label}（${signals.size}）：$samples")
                }
            }
        }
        app.coverage?.let { coverage ->
            builder.appendLine(
                "- 扫描覆盖：二进制 ${coverage.binariesScanned} 个（${coverage.binaryBytes / 1024 / 1024} MiB）· " +
                    "内容文件 ${coverage.dataFilesScanned} 个（${coverage.dataBytes / 1024 / 1024} MiB）· " +
                    "大文件头探测 ${coverage.largeFilesProbed} 个 · 压缩包目录 ${coverage.archivesListed} 个 · " +
                    "跳过媒体/其他 ${coverage.dataFilesSkipped} 个"
            )
            coverage.notes.forEach { builder.appendLine("  - ${md(it)}") }
        }
        if (app.modelArtifacts.isNotEmpty()) {
            builder.appendLine("- 模型资产：")
            app.modelArtifacts.forEach {
                builder.appendLine(
                    "  - `${md(it.path)}` · ${it.format} · ${it.category.label} · " +
                        "${it.confidence} · ${it.sizeBytes?.let { size -> "$size bytes" } ?: "大小未知"}"
                )
            }
        }
        if (app.runtimeArtifacts.isNotEmpty()) {
            builder.appendLine("- 推理运行时：")
            app.runtimeArtifacts.forEach {
                builder.appendLine("  - ${it.family} · `${md(it.path)}`")
            }
        }
        if (app.configArtifacts.isNotEmpty()) {
            builder.appendLine("- 模型配置：")
            app.configArtifacts.forEach { config ->
                builder.appendLine(
                    "  - `${md(config.path)}` · 内嵌模型：${if (config.embeddedModel) "是" else "否"} · " +
                        "引用模型：${if (config.referencesModel) "是" else "否"} · " +
                        "SHA-256 `${config.sha256}`"
                )
                config.promptFields.forEach { prompt ->
                    builder.appendLine(
                        "    - 提示词字段 `${md(prompt.field)}` · ${prompt.valueLength} chars · " +
                            "SHA-256 `${prompt.valueSha256}`"
                    )
                }
            }
        }
        if (app.backgroundCapabilities.isNotEmpty()) {
            builder.appendLine("- 后台能力：${app.backgroundCapabilities.joinToString { it.kind }}")
        }
        if (app.weakClues.isNotEmpty()) {
            builder.appendLine("- 弱线索：")
            app.weakClues.forEach { builder.appendLine("  - `${md(it.path)}` — ${it.reason}") }
        }
        if (app.warnings.isNotEmpty()) {
            builder.appendLine("- 警告：${app.warnings.joinToString("；")}")
        }
        builder.appendLine()
        builder.appendLine("<details>")
        builder.appendLine("<summary>📣 一键脱敏上报片段（已剔除序列号与隐私字段，可直接复制到 GitHub Issue）</summary>")
        builder.appendLine()
        builder.appendLine("```markdown")
        builder.appendLine(desensitizedSnippet(report, app))
        builder.appendLine("```")
        builder.appendLine()
        builder.appendLine("上报入口：https://github.com/Winddfall/LUMEN/issues/new?template=app_sighting.yml")
        builder.appendLine("</details>")
    }

    internal fun desensitizedSnippet(report: ScanReport, app: AppScan): String {
        val namePrefix = app.displayName?.takeIf { it.isNotBlank() }?.let { "${md(it)} " } ?: ""
        val versionText = app.versionCode?.toString() ?: "未知"
        val stageText = app.verdict?.takeIf { it.stage != dev.lumen.CapabilityStage.NONE }?.stage?.label
            ?: "已发现 LLM 线索"
        val formats = app.modelArtifacts.map { it.format }.distinct().joinToString(", ")
            .ifBlank { "无直接模型文件" }
        val runtimes = app.runtimeArtifacts.map { it.family }.distinct().joinToString(", ")
            .ifBlank { "未识别" }
        val signalCount = app.binaryEvidence.sumOf { it.signals.size }
        return listOf(
            "- 应用：$namePrefix(`${md(app.packageName)}`) · 版本 `$versionText`",
            "- 平台：${md(report.device.platform)} ${md(report.device.androidRelease)} (`${md(report.device.abi)}`) · LUMEN ${md(report.metadata.toolVersion)}",
            "- 证据阶段：$stageText",
            "- 模型格式：${md(formats)}",
            "- 推理框架：${md(runtimes)}",
            "- 线索统计：模型资产 ${app.modelArtifacts.size} · 配置线索 ${app.configArtifacts.size} · 二进制信号 $signalCount",
        ).joinToString("\n")
    }

    private fun md(value: String): String = value
        .replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("\n", " ")

    private fun maskSerial(serial: String): String =
        if (serial.length <= 4) "****" else "****${serial.takeLast(4)}"

    private fun blindSpotsFor(platform: String): List<String> =
        if (platform.equals("iOS", ignoreCase = true)) {
            listOf(
                "扫描依赖越狱设备和 root SSH；未越狱 iOS 设备无法读取其他应用的 Data 容器。",
                "文件受到 iOS Data Protection 保护，设备锁定或文件保护等级过高时可能无法读取。",
                "Keychain、系统数据库和受 entitlement 保护的数据不在普通文件扫描范围内。",
                "部分系统级模型或 Apple 托管模型位于应用容器之外，不会出现在应用目录扫描结果中。",
                "App Group、插件扩展和主应用之间的容器归属采用 best-effort 映射。",
                "深度扫描按文件头识别 GGUF/GGML/Safetensors/TFLite/ExecuTorch 和压缩包；MNN 权重没有固定文件头，只能靠文件名、目录和配置推断。",
                "加密或自定义打包的模型、只存在于内存中的模型、以及按需下载后已删除的模型无法被静态扫描发现。",
                "二进制符号证明 LLM 代码已编译进应用（能力/意图），不证明代码路径对当前账号开启或曾经执行。",
                "远程模型地址只被记录，LUMEN 不会访问这些地址，也不验证其当前是否可下载。",
                "模型文件存在不代表模型被加载、执行、持续运行或导致发热。",
                "本次扫描是静态只读检查，不包含动态资源采样或网络流量归因。",
            )
        } else {
            listOf(
                "普通 ADB shell 不能读取其他应用的完整 /data/data/<package> 私有目录。",
                "应用内部私有目录中的模型、运行时和配置可能完全不可见。",
                "当前只扫描 ADB shell 当前用户可见的应用和外部数据，不覆盖其他用户、工作资料或分身空间。",
                "部分应用会延迟下载模型；当前扫描只能证明扫描时可见的文件状态。",
                "首版主要按文件后缀和配置结构识别模型；加密、混淆、改名或嵌套在压缩包中的模型可能无法识别。",
                "模型类别由文件路径和配置字段推断，不代表应用已经执行该模型。",
                "模型文件存在不代表模型被加载、执行、持续运行或导致发热。",
                "Android 没有统一的跨厂商 API 提供逐应用 GPU/NPU 使用率。",
                "本次扫描是静态只读检查，不包含动态资源采样或网络流量归因。",
            )
        }
}
