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
    val adbPath = Platform.findAdb(options.adb)
        ?: throw CliError("没有找到 adb", "运行 lumen setup 自动安装。")
    val adb = Adb(adbPath)
    val inspector = DeviceInspector(adb)
    val device = inspector.inspect(inspector.select(options.serial))
    return Executor(adb, device.serial) to device.serial
}

/** `lumen plan [扫描目录]` : read a previous scan and write plan.json/plan.txt. Never touches the phone. */
internal fun planCommand(options: Options) {
    Ui.forcePlain = options.plain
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
    val box = Ui.Box()
    box.top("缓解计划 · 尚未执行")
    box.line()
    box.row("设备", plan.deviceModel)
    box.row("生成", plan.createdAt.take(19).replace('T', ' '))
    box.line()
    if (plan.actions.isEmpty()) {
        box.divider("动作")
        box.line()
        box.line("${Ui.ok} 没有需要限制的应用")
        box.line()
    } else {
        box.divider("可自动执行 · 可回滚")
        box.line()
        plan.actions.groupBy { it.packageName }.forEach { (pkg, items) ->
            box.line(Ui.bold(pkg) + "  " + Ui.dim(items.first().reason))
            items.forEach { action ->
                val cap = Capabilities.byId(action.capabilityId)
                box.line("  ${Ui.amber("▸")} ${cap?.title ?: action.capabilityId}")
                box.wrap("副作用：" + action.sideEffect, "     ").forEach(box::line)
            }
            box.line()
        }
    }
    if (plan.manual.isNotEmpty()) {
        box.divider("需人工确认 · LUMEN 不会执行")
        box.line()
        plan.manual.forEach { item ->
            box.line("${item.packageName}  " + Ui.dim(item.action.title))
            box.wrap(item.why, "  ").forEach(box::line)
        }
        box.line()
    }
    box.divider("说明")
    box.line()
    box.wrap("这些是后台限制，不代表资源消耗已下降，也不代表发热问题已解决。").forEach(box::line)
    box.bottom()
}

/** `lumen apply [目录]` : execute a saved plan after confirmation, verify each change, write rollback files. */
internal fun applyCommand(options: Options) {
    Ui.forcePlain = options.plain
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
    if (maskSerial(serial) != plan.deviceSerial && serial != plan.deviceSerial) {
        throw CliError(
            "当前连接的设备和计划不是同一台",
            "计划针对 ${plan.deviceModel}。请接上那台手机，或重新对当前设备运行 lumen scan 和 lumen plan。",
        )
    }
    val realPlan = plan.copy(deviceSerial = serial)

    Ui.section("执行")
    val report = executor.apply(realPlan) { r ->
        val mark = when (r.outcome) {
            Outcome.APPLIED -> Ui.ok
            Outcome.ALREADY -> Ui.dim("=")
            else -> Ui.bad
        }
        println("  $mark ${Ui.padCjk(r.packageName, 34)}${Ui.dim(r.capabilityId)}  ${r.outcome.label}")
    }
    val files = Journal.writeApplied(dir, realPlan, report)

    val applied = report.applied.size
    val failed = report.records.count { it.outcome != Outcome.APPLIED && it.outcome != Outcome.ALREADY }
    println()
    if (applied > 0) Ui.good("后台限制已应用：$applied 项，已逐项复查。") else Ui.caution("没有任何限制生效。")
    if (failed > 0) {
        Ui.caution("$failed 项未生效，原因见 ${files.applied?.path}。失败项不会出现在回滚记录里，也没有改动设备。")
    }
    files.rollbackJson?.let { Ui.note("回滚：lumen rollback ${dir.path}") }
}

/** `lumen rollback [目录]` : restore every entry that was actually applied, then re-read to prove it. */
internal fun rollbackCommand(options: Options) {
    Ui.forcePlain = options.plain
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
        println("  $mark ${Ui.padCjk(r.packageName, 34)}${Ui.dim(r.capabilityId)}  ${r.outcome.label}")
    }
    Journal.writeRollbackResult(dir, report)
    val bad = report.records.count { it.outcome != Outcome.ROLLED_BACK }
    println()
    if (bad == 0) Ui.good("已全部恢复，并逐项复查通过。") else Ui.caution("$bad 项没能恢复，详情见 ${File(dir, "rollback-result.txt").path}。")
}

private fun lookupApp(options: Options, packageName: String): dev.lumen.AppScan {
    val adbPath = Platform.findAdb(options.adb)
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
