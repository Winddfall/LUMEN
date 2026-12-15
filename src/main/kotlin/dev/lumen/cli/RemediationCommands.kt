package dev.lumen.cli

import com.google.gson.Gson
import dev.lumen.ScanReport
import dev.lumen.TOOL_VERSION
import dev.lumen.adb.Adb
import dev.lumen.device.DeviceInspector
import dev.lumen.platform.Platform
import dev.lumen.remediation.Capabilities
import dev.lumen.remediation.Executor
import dev.lumen.remediation.Journal
import dev.lumen.remediation.Outcome
import dev.lumen.remediation.Planner
import dev.lumen.remediation.RemediationPlan
import java.io.File
import java.time.OffsetDateTime

private fun connectedExecutor(options: Options): Pair<Executor, String> {
    val adbPath = Platform.findAdb()
        ?: throw CliError("没有找到 adb", "运行 lumen setup 自动安装。")
    val adb = Adb(adbPath)
    val inspector = DeviceInspector(adb)
    val device = inspector.inspect(inspector.select(options.serial))
    return Executor(adb, device.serial) to device.serial
}

/** `lumen plan [扫描目录]` : read a previous scan and write plan.json/plan.txt. Never touches the phone. */
internal fun planCommand(options: Options) {
    Ui.banner(TOOL_VERSION)
    val dir = File(options.positionals.firstOrNull() ?: options.output.path)
    val reportFile = if (dir.isDirectory) File(dir, "report.json") else dir
    if (!reportFile.isFile) {
        throw CliError("找不到扫描报告：${reportFile.path}", "先运行 lumen scan --out ${dir.path}，再生成计划。")
    }
    val report = Gson().fromJson(reportFile.readText(), ScanReport::class.java)
    if (report.device.platform.equals("iOS", ignoreCase = true)) {
        throw CliError("iOS 设备没有可回滚的后台限制", "缓解与回滚目前只支持 Android（AppOps / 待机分组）。")
    }
    val explicit = options.packageName?.let { setOf(it) } ?: emptySet()
    val fromReport = if (explicit.isNotEmpty()) report.apps.filter { it.packageName in explicit } else report.apps
    val apps = if (explicit.isNotEmpty() && fromReport.isEmpty()) {
        // The report only lists apps with findings. An app the user names explicitly may be absent;
        // look it up on the phone so a system app or a shared UID is still refused.
        listOf(lookupApp(options, explicit.single()))
    } else {
        fromReport
    }
    val plan = Planner.build(apps, report.risks, report.device.serial, report.device.displayName, OffsetDateTime.now().toString(), explicit)
    val outDir = if (dir.isDirectory) dir else dir.parentFile ?: File(".")
    Journal.writePlan(outDir, plan)
    printPlan(plan)
    Ui.note("计划已写入 ${File(outDir, "plan.txt").path}")
    if (plan.actions.isNotEmpty()) Ui.note("确认无误后执行：lumen apply ${outDir.path}")
}

internal fun printPlan(plan: RemediationPlan) {
    val grouped = plan.actions.groupBy { it.packageName }
    val box = Ui.Box()
    box.top("后台限制计划 · 尚未执行")
    box.line()
    box.row("设备", plan.deviceModel)
    box.row("数量", if (grouped.isEmpty()) "0 个应用" else "共 ${grouped.size} 个应用")
    box.line()
    if (grouped.isEmpty()) {
        box.divider("结果")
        box.line()
        box.line("${Ui.ok} 没有需要限制的应用")
        box.line()
    } else {
        box.divider("将限制后台运行")
        box.line()
        grouped.values.forEach { items ->
            box.line("  ${Ui.amber("·")} ${Ui.bold(items.first().label)}")
        }
        box.line()
        box.divider("具体操作（全部可一键恢复）")
        box.line()
        box.line("  1. 禁止退到后台后继续偷偷运行")
        box.line("  2. 设为低活跃待机，减少后台唤醒")
        box.line()
    }
    val protectedItems = plan.manual.filter { it.action != dev.lumen.remediation.ManualAction.FORCE_STOP }
    if (protectedItems.isNotEmpty()) {
        box.divider("已自动跳过（保护系统功能）")
        box.line()
        protectedItems.forEach { item ->
            box.line("  ${Ui.dim("·")} ${item.label}")
        }
        box.line()
    }
    box.divider("效果与提醒")
    box.line()
    box.wrap("限制后通常可改善后台耗电、内存占用与手机发热；前台打开使用不受影响，后台推送或下载可能会有延迟。随时可运行 lumen rollback 一键恢复原状。").forEach(box::line)
    box.bottom()
}

/** `lumen apply [目录]` : execute a saved plan after confirmation, verify each change, write rollback files. */
internal fun applyCommand(options: Options) {
    Ui.banner(TOOL_VERSION)
    val dir = File(options.positionals.firstOrNull() ?: options.output.path)
    val plan = try {
        Journal.readPlan(dir)
    } catch (error: IllegalArgumentException) {
        throw CliError(error.message ?: "找不到计划", "先运行 lumen plan ${dir.path} 生成计划。")
    }
    if (plan.actions.isEmpty()) {
        Ui.good("计划里没有动作，什么都不用做。")
        return
    }
    printPlan(plan)
    println()
    Ui.caution("即将修改手机 ${Ui.bold(plan.deviceModel)} 上的 ${plan.actions.map { it.packageName }.distinct().size} 个应用。")
    if (!confirm("确认执行？执行前会记录每一项的原值，之后可用 lumen rollback 恢复。", options.yes)) {
        Ui.note("已取消，设备没有任何改动。")
        return
    }

    val (executor, serial) = connectedExecutor(options.copy(serial = options.serial))
    executePlan(dir, plan, executor, serial)
}

internal fun executePlan(dir: File, plan: RemediationPlan, executor: Executor, serial: String) {
    if (maskSerial(serial) != plan.deviceSerial && serial != plan.deviceSerial) {
        throw CliError(
            "当前连接的设备和计划不是同一台",
            "计划针对 ${plan.deviceModel}。请接上那台手机，或重新对当前设备运行 lumen scan 和 lumen plan。",
        )
    }
    val realPlan = plan.copy(deviceSerial = serial)

    val labelsByPkg = realPlan.actions.associate { it.packageName to it.label }
    Ui.section("执行")
    val report = executor.apply(realPlan) { r ->
        val mark = when (r.outcome) {
            Outcome.APPLIED -> Ui.ok
            Outcome.ALREADY -> Ui.dim("=")
            else -> Ui.bad
        }
        val appLabel = labelsByPkg[r.packageName] ?: r.packageName
        val actionLabel = when (r.capabilityId) {
            "run-any-in-background" -> "禁止后台运行"
            "standby-bucket" -> "低活跃待机"
            else -> r.capabilityId
        }
        println("  $mark ${Ui.padCjk(appLabel, 24)}${Ui.dim(Ui.padCjk(actionLabel, 14))}${r.outcome.label}")
    }
    val files = Journal.writeApplied(dir, realPlan, report)

    val applied = report.applied.size
    val failedRecords = report.records.filter { it.outcome != Outcome.APPLIED && it.outcome != Outcome.ALREADY }
    println()
    if (applied > 0) Ui.good("后台限制已应用：$applied 项，已逐项复查。") else Ui.caution("没有任何限制生效。")
    if (failedRecords.isNotEmpty()) {
        renderRemediationAdvice(
            title = "${failedRecords.size} 项未生效 · 建议处理",
            advice = remediationAdvice(failedRecords, labelsByPkg, dir.path),
            detailPath = files.applied?.path,
        )
    }
    files.rollbackJson?.let { Ui.note("随时可一键恢复：lumen rollback ${dir.path}") }
}

/** `lumen rollback [目录]` : restore every entry that was actually applied, then re-read to prove it. */
internal fun rollbackCommand(options: Options) {
    Ui.banner(TOOL_VERSION)
    val dir = File(options.positionals.firstOrNull() ?: options.output.path)
    val file = try {
        Journal.readRollback(dir)
    } catch (error: IllegalArgumentException) {
        throw CliError(error.message ?: "找不到回滚记录", "只有成功执行过 lumen apply 才会生成回滚记录。")
    }
    Ui.section("回滚内容")
    file.entries.forEach { e ->
        val cap = Capabilities.byId(e.capabilityId)
        Ui.bullet("${e.packageName}  ${cap?.title ?: e.capabilityId}  ${Ui.dim("${e.appliedValue} → ${e.original}")}")
    }
    if (!confirm("把以上 ${file.entries.size} 项恢复到修改前的值？", options.yes)) {
        Ui.note("已取消。")
        return
    }
    val (executor, serial) = connectedExecutor(options)
    if (serial != file.deviceSerial && maskSerial(serial) != file.deviceSerial) {
        throw CliError("当前连接的设备和回滚记录不是同一台", "回滚记录属于 ${file.deviceModel}，请接上那台手机。")
    }
    val report = executor.rollback(file.entries) { r ->
        val mark = if (r.outcome == Outcome.ROLLED_BACK) Ui.ok else Ui.bad
        val actionLabel = when (r.capabilityId) {
            "run-any-in-background" -> "禁止后台运行"
            "standby-bucket" -> "低活跃待机"
            else -> r.capabilityId
        }
        println("  $mark ${Ui.padCjk(r.packageName, 28)}${Ui.dim(Ui.padCjk(actionLabel, 14))}${r.outcome.label}")
    }
    val resultFile = Journal.writeRollbackResult(dir, report)
    val failedRecords = report.records.filter { it.outcome != Outcome.ROLLED_BACK }
    println()
    if (failedRecords.isEmpty()) {
        Ui.good("已全部恢复，并逐项复查通过。")
    } else {
        renderRemediationAdvice(
            title = "${failedRecords.size} 项未能恢复 · 建议处理",
            advice = remediationAdvice(failedRecords, emptyMap(), dir.path),
            detailPath = resultFile.path,
        )
    }
}

internal fun remediationAdvice(
    failed: List<dev.lumen.remediation.ActionRecord>,
    labelsByPkg: Map<String, String>,
    dirPath: String,
): List<String> {
    val advice = mutableListOf<String>()
    fun names(records: List<dev.lumen.remediation.ActionRecord>): String =
        records.map { labelsByPkg[it.packageName] ?: it.packageName }.distinct().joinToString("、") { "「$it」" }

    val standbyNotVerified = failed.filter { it.outcome == Outcome.NOT_VERIFIED && it.capabilityId == "standby-bucket" }
    if (standbyNotVerified.isNotEmpty()) {
        advice += "${names(standbyNotVerified)} 的「低活跃待机」未生效：通常是因为应用刚打开过、仍在后台活跃或在省电白名单里，系统立刻把它恢复了。先把应用从后台划掉并回到桌面，再重跑 lumen apply $dirPath（若它的「禁止后台运行」已生效，通常已能拦住主要后台活动）。"
    }

    val bgNotVerified = failed.filter { it.outcome == Outcome.NOT_VERIFIED && it.capabilityId != "standby-bucket" }
    if (bgNotVerified.isNotEmpty()) {
        advice += "${names(bgNotVerified)} 的后台限制写入后被系统还原：部分国产系统会锁定该开关，请到手机「设置 → 应用管理 → 电池/耗电管理」里手动改为禁止后台运行。"
    }

    val denied = failed.filter { it.outcome == Outcome.DENIED }
    if (denied.isNotEmpty()) {
        advice += "${names(denied)} 被手机系统拒绝修改：小米 / HyperOS / OPPO 等机型请先在「开发者选项」中打开「USB 调试（安全设置）」或「禁止权限监控」后重试，也可直接在手机「设置 → 应用 → 电池」里手动限制。"
    }

    val unsupported = failed.filter { it.outcome == Outcome.UNSUPPORTED || it.outcome == Outcome.UNREADABLE }
    if (unsupported.isNotEmpty()) {
        advice += "${names(unsupported)} 的该项开关不被当前系统支持（LUMEN 已跳过未改动设备），可在手机「设置 → 应用 → 电池」里手动关闭后台运行。"
    }

    val timedOut = failed.filter { it.outcome == Outcome.TIMEOUT }
    if (timedOut.isNotEmpty()) {
        advice += "${names(timedOut)} 执行超时：请保持手机解锁亮屏、检查数据线连接后重新运行 lumen apply $dirPath。"
    }

    val rollbackFailed = failed.filter { it.outcome == Outcome.ROLLBACK_FAILED }
    if (rollbackFailed.isNotEmpty()) {
        advice += "${names(rollbackFailed)} 未能自动恢复：请保持手机解锁并重跑 lumen rollback $dirPath，或在手机「设置 → 应用 → 电池」里将其改回「优化/不限制」。"
    }

    return advice
}

private fun renderRemediationAdvice(title: String, advice: List<String>, detailPath: String?) {
    if (advice.isEmpty()) return
    println()
    val box = Ui.Box()
    box.top(title)
    box.line()
    advice.forEachIndexed { idx, text ->
        val prefix = if (advice.size == 1) "" else "${idx + 1}. "
        val cont = " ".repeat(prefix.length)
        box.wrap(text, prefix).forEachIndexed { lineIdx, line ->
            box.line(if (lineIdx == 0) line else cont + line.removePrefix(prefix))
        }
        if (idx < advice.lastIndex) box.line()
    }
    if (detailPath != null) {
        box.line()
        box.line(Ui.dim("详细日志：$detailPath（未生效项未改动设备）"))
    }
    box.bottom()
}

private fun lookupApp(options: Options, packageName: String): dev.lumen.AppScan {
    val adbPath = Platform.findAdb()
        ?: throw CliError("报告里没有 $packageName，且找不到 adb 去手机上查", "运行 lumen setup 自动安装，或先对它做一次 lumen scan --pkg $packageName。")
    val adb = Adb(adbPath)
    val inspector = DeviceInspector(adb)
    val device = inspector.inspect(inspector.select(options.serial))
    val scanner = dev.lumen.device.DeviceScanner(adb)
    val record = scanner.listPackages(device.serial).firstOrNull { it.packageName == packageName }
        ?: throw CliError("手机上没有安装 $packageName", "检查包名拼写；lumen scan 的报告里可以找到包名。")
    val dump = adb.shell(device.serial, "dumpsys package ${dev.lumen.adb.shellQuote(packageName)}", timeoutSec = 60)
    val meta = dev.lumen.android.DumpsysParser.parse(dump.output)[packageName]
    return dev.lumen.AppScan(
        packageName = packageName,
        versionCode = record.versionCode,
        uid = record.uid,
        isSystem = record.isSystem || meta?.isSystem == true,
        sharedUser = meta?.sharedUser,
        installer = meta?.installer,
        apkPaths = listOf(record.baseApkPath),
    )
}
