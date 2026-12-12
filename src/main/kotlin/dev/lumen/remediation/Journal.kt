package dev.lumen.remediation

import com.google.gson.GsonBuilder
import java.io.File
import java.time.OffsetDateTime

data class RollbackEntry(
    val packageName: String,
    val capabilityId: String,
    val original: String,
    val appliedValue: String,
)

data class RollbackFile(
    val schema: Int = 1,
    val createdAt: String,
    val deviceSerial: String,
    val deviceModel: String,
    val entries: List<RollbackEntry>,
)

data class JournalFiles(val plan: File, val applied: File?, val rollbackJson: File?, val rollbackTxt: File?)

object Journal {
    private val gson = GsonBuilder().setPrettyPrinting().create()

    fun writePlan(dir: File, plan: RemediationPlan): File {
        dir.mkdirs()
        val file = File(dir, "plan.json")
        file.writeText(gson.toJson(plan))
        File(dir, "plan.txt").writeText(renderPlan(plan))
        return file
    }

    fun readPlan(file: File): RemediationPlan {
        val path = if (file.isDirectory) File(file, "plan.json") else file
        require(path.isFile) { "找不到计划文件：${path.absolutePath}" }
        return gson.fromJson(path.readText(), RemediationPlan::class.java)
    }

    fun writeApplied(dir: File, plan: RemediationPlan, report: ExecutionReport): JournalFiles {
        dir.mkdirs()
        val applied = File(dir, "applied.txt").apply { writeText(renderApplied(report)) }
        val reversible = report.applied
        var rollbackJson: File? = null
        var rollbackTxt: File? = null
        if (reversible.isNotEmpty()) {
            val entries = reversible.map { RollbackEntry(it.packageName, it.capabilityId, it.original!!, it.target) }
            rollbackJson = File(dir, "rollback.json").apply {
                writeText(gson.toJson(RollbackFile(createdAt = OffsetDateTime.now().toString(), deviceSerial = plan.deviceSerial, deviceModel = plan.deviceModel, entries = entries)))
            }
            rollbackTxt = File(dir, "rollback.txt").apply { writeText(renderRollbackCommands(plan, entries)) }
        } else {
            File(dir, "rollback.json").delete()
            File(dir, "rollback.txt").delete()
        }
        return JournalFiles(File(dir, "plan.txt"), applied, rollbackJson, rollbackTxt)
    }

    fun readRollback(file: File): RollbackFile {
        val path = if (file.isDirectory) File(file, "rollback.json") else file
        require(path.isFile) { "找不到回滚文件：${path.absolutePath}（只有成功应用过限制才会生成）" }
        return gson.fromJson(path.readText(), RollbackFile::class.java)
    }

    fun writeRollbackResult(dir: File, report: ExecutionReport): File =
        File(dir, "rollback-result.txt").apply { writeText(renderApplied(report)) }

    private fun renderPlan(plan: RemediationPlan): String = buildString {
        appendLine("LUMEN 缓解计划（尚未执行）")
        appendLine("设备：${plan.deviceModel}  生成：${plan.createdAt}")
        appendLine()
        if (plan.actions.isEmpty()) appendLine("没有需要限制的应用。")
        plan.actions.groupBy { it.packageName }.forEach { (pkg, items) ->
            appendLine("■ $pkg")
            appendLine("  依据：${items.first().reason}")
            items.forEach { a ->
                val cap = Capabilities.byId(a.capabilityId)
                appendLine("  - ${cap?.title ?: a.capabilityId} → ${a.restrictedValue}")
                appendLine("    副作用：${a.sideEffect}")
            }
        }
        if (plan.manual.isNotEmpty()) {
            appendLine()
            appendLine("以下动作 LUMEN 不会自动执行，仅供你自行判断：")
            plan.manual.forEach { appendLine("  - ${it.packageName}：${it.action.title}（${it.why}）") }
        }
        if (plan.skipped.isNotEmpty()) {
            appendLine()
            appendLine("已跳过：")
            plan.skipped.forEach { appendLine("  - $it") }
        }
        appendLine()
        appendLine("说明：这些是后台限制，不代表资源消耗已下降，也不代表问题已解决。")
    }

    private fun renderApplied(report: ExecutionReport): String = buildString {
        report.records.forEach { r ->
            appendLine("[${r.outcome.label}] ${r.packageName}  ${r.capabilityId}")
            appendLine("  原值=${r.original ?: "?"}  目标=${r.target}  复查=${r.after ?: "?"}  exit=${r.exitCode}")
            if (r.command.isNotBlank()) appendLine("  命令：adb shell ${r.command}")
            if (r.output.isNotBlank()) appendLine("  输出：${r.output.lines().take(4).joinToString(" | ")}")
        }
    }

    private fun renderRollbackCommands(plan: RemediationPlan, entries: List<RollbackEntry>): String = buildString {
        appendLine("# 只包含已成功生效的动作。推荐用：lumen rollback <目录>；也可手动逐条执行：")
        entries.forEach { e ->
            val cap = Capabilities.byId(e.capabilityId) ?: return@forEach
            appendLine("adb -s ${plan.deviceSerial} shell ${cap.writeCommand(e.packageName, e.original)}")
        }
    }
}
