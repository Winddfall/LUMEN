package dev.lumen.cli

import dev.lumen.ScanMetadata
import dev.lumen.TOOL_VERSION
import dev.lumen.adb.Adb
import dev.lumen.device.DeviceInspector
import dev.lumen.device.DeviceScanner
import dev.lumen.device.LumenDeviceException
import dev.lumen.ios.IosScanner
import dev.lumen.ios.IosSsh
import dev.lumen.ios.IosSshException
import dev.lumen.ios.SshConfig
import dev.lumen.platform.Platform
import dev.lumen.report.ReportWriter
import dev.lumen.risk.RiskPolicy
import java.io.File
import kotlin.system.exitProcess

internal data class Options(
    val command: String,
    val serial: String?,
    val output: File,
    val packageName: String?,
    val includeSystem: Boolean,
    val iosHost: String,
    val iosPort: Int,
    val iosUser: String,
    val iosIdentity: String?,
    val iosKnownHosts: String?,
    val yes: Boolean,
    val noCache: Boolean = false,
    val positionals: List<String>,
)

internal data class PackageSelection(
    val packages: List<dev.lumen.PackageRecord>,
    val skippedSystemCount: Int,
    val thirdPartyOnly: Boolean,
)

internal fun selectScanPackages(
    allPackages: List<dev.lumen.PackageRecord>,
    packageName: String?,
    includeSystem: Boolean,
): PackageSelection {
    val thirdPartyOnly = !includeSystem && packageName == null
    val skippedSystem = if (thirdPartyOnly) allPackages.count { it.isSystem } else 0
    val selected = allPackages.filter { record ->
        (!thirdPartyOnly || !record.isSystem) &&
            (packageName == null || record.packageName == packageName)
    }
    return PackageSelection(selected, skippedSystem, thirdPartyOnly)
}

internal fun formatScanScope(selection: PackageSelection): String {
    val count = selection.packages.size
    if (count == 1 && !selection.thirdPartyOnly) return selection.packages.first().packageName
    if (count == 1 && selection.skippedSystemCount == 0) return selection.packages.first().packageName
    return if (selection.thirdPartyOnly) {
        "$count 个第三方应用"
    } else {
        "$count 个应用"
    }
}

internal class CliError(override val message: String, val hint: String? = null) : Exception(message)

private val supportedCommands = setOf("wizard", "setup", "scan", "doctor", "devices", "plan", "apply", "rollback", "ios")

fun main(args: Array<String>) {
    try {
        run(args)
    } catch (error: SilentExit) {
        exitProcess(error.code)
    } catch (error: CliError) {
        Ui.problem(error.message, listOfNotNull(error.hint))
        exitProcess(1)
    } catch (error: LumenDeviceException) {
        Ui.problem(error.message, listOf(error.hint))
        exitProcess(1)
    } catch (error: IosSshException) {
        Ui.problem(error.message, listOf(error.hint))
        exitProcess(1)
    } catch (error: Exception) {
        Ui.problem(error.message ?: error::class.simpleName ?: "未知错误", listOf("如果持续失败，请带上这条信息反馈。"))
        exitProcess(1)
    }
}

private fun run(args: Array<String>) {
    if (args.contains("--help") || args.contains("-h")) {
        usage()
        return
    }
    if (args.isEmpty()) {
        if (canPrompt()) wizardCommand(defaultWizardOptions()) else usage()
        return
    }
    if (args.contains("--version") || args.contains("-v")) {
        println("LUMEN $TOOL_VERSION")
        return
    }

    val options = parse(args.toList())
    when (options.command) {
        "wizard" -> return wizardCommand(options)
        "setup" -> return setupCommand(options)
        "plan" -> return planCommand(options)
        "apply" -> return applyCommand(options)
        "rollback" -> return rollbackCommand(options)
        "scan", "doctor" -> return routedCommand(options, options.command)
    }
    if (options.command.startsWith("ios:")) {
        runIos(options)
        return
    }
    if (options.command != "devices") throw CliError("未知命令：${options.command}")
    val adbPath = Platform.findAdb()
        ?: throw CliError(
            "没有找到 adb",
            "运行 lumen setup 自动安装。",
        )
    val adb = Adb(adbPath)
    val inspector = DeviceInspector(adb)

    when (options.command) {
        "devices" -> devices(adb)
        "doctor" -> doctor(adb, inspector, options)
        "scan" -> scan(adb, inspector, options)
        else -> throw CliError("未知命令：${options.command}")
    }
}

internal fun runIos(options: Options) {
    if (options.command == "ios:setup") {
        iosSetupCommand(options)
        return
    }
    val ssh = IosSsh(
        SshConfig(
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = options.iosIdentity,
            knownHosts = options.iosKnownHosts,
        )
    )
    val scanner = IosScanner(ssh)
    when (options.command) {
        "ios:doctor" -> {
            val device = scanner.inspectDevice()
            println("LUMEN iOS doctor")
            println("  target     ${ssh.targetLabel}")
            println("  device     ${device.model}")
            println("  system     ${device.androidRelease} (${device.sdk})")
            println("  abi        ${device.abi}")
            println("  access     root + data-readable")
            println("  status     ready")
        }
        "ios:scan" -> {
            Ui.banner(TOOL_VERSION)
            Ui.section("扫描")
            Ui.row("目标", ssh.targetLabel)
            val scopeHint = when {
                options.packageName != null -> options.packageName
                options.includeSystem -> "全部应用"
                else -> "第三方应用"
            }
            Ui.row("范围", scopeHint)
            Ui.row("输出", options.output.path)
            println()
            Ui.note("正在读取设备应用清单与目录线索…")
            var beam: Ui.Beam? = null
            val result = scanner.scan(
                packageName = options.packageName,
                includeSystem = options.includeSystem,
                onProgress = { p ->
                    val bar = beam ?: Ui.Beam(p.total, "扫描").also { beam = it }
                    bar.update(p.completed)
                },
            )
            beam?.commit()
            println()
            val risks = result.apps.mapNotNull(RiskPolicy::assess)
            val files = ReportWriter.write(
                outputDir = options.output,
                device = result.device,
                packages = result.packages,
                scannedPackages = result.completedPackages.size,
                failedPackages = result.failedPackages,
                apps = result.apps,
                risks = risks,
                warnings = result.warnings,
            )
            val review = risks.count { it.level == dev.lumen.RiskLevel.REVIEW }
            val llmApps = result.apps.count { it.hasLlmEvidence }
            val llm = result.apps.filter { it.verdict?.isLlm == true }

            val box = Ui.Box()
            box.top("LUMEN $TOOL_VERSION")
            box.line()
            box.line("${Ui.bold(result.device.model)}  " + Ui.dim("iOS/iPadOS ${result.device.androidRelease} · ${result.device.abi}"))
            val scopeLabel = if (result.thirdPartyOnly) "${result.completedPackages.size} 个第三方应用/容器" else "${result.completedPackages.size} 个应用/容器"
            box.line(Ui.dim("深度扫描 · 读取 $scopeLabel 的二进制、资源与数据容器"))
            box.line()
            box.divider("结果")
            box.line()
            box.row("完成", "${result.completedPackages.size}" + if (result.failedPackages.isNotEmpty()) "    " + Ui.red("失败 ${result.failedPackages.size}") else "    " + Ui.dim("失败 0"))
            box.row("有线索", "${result.apps.size} 个应用")
            box.row("LLM 候选", if (llmApps > 0) Ui.amber("$llmApps 个") else Ui.dim("0"))
            box.row("建议复核", if (review > 0) Ui.amber("$review 个") else Ui.dim("0"))
            box.line()
            if (llm.isNotEmpty()) {
                box.divider("LLM 证据")
                box.line()
                box.line(Ui.dim("点亮越多，证据越深；不代表正在运行"))
                llm.sortedByDescending { it.verdict?.stage?.rank ?: 0 }.take(8).forEach { app ->
                    val name = app.displayName?.takeIf { it.isNotBlank() }
                    val cell = if (name != null) Ui.bold(name) + " " + Ui.dim(app.packageName) else app.packageName
                    val ladder = Ui.ladder(app.verdict!!.stage)
                    val nameWidth = (box.width - 4 - Ui.visibleWidth(ladder) - 2).coerceIn(14, 38)
                    box.line(Ui.padAnsi(cell, nameWidth) + "  " + ladder)
                }
                if (llm.size > 8) box.line(Ui.dim("…另有 ${llm.size - 8} 个"))
                box.line()
            }
            box.divider("报告")
            box.line()
            box.line(Ui.dim("目录  ") + options.output.absolutePath)
            box.line(Ui.dim("文件  ") + "report.md · report.json · blind-spots.md · inventory.tsv")
            box.bottom()
            result.warnings.forEach { Ui.caution(it) }
            dev.lumen.platform.Notifier.send(
                "LUMEN iOS 扫描完成",
                "${result.completedPackages.size} 个应用，LLM 候选 $llmApps，建议复核 $review。报告：${files.markdown.name}",
            )
        }
        else -> throw CliError("未知 iOS 命令：${options.command}")
    }
}

internal fun devices(adb: Adb) {
    val devices = adb.devices()
    if (devices.isEmpty()) {
        println("没有检测到 Android 设备")
        return
    }
    println("%-18s %-12s %-24s %s".format("SERIAL", "STATE", "MODEL", "PRODUCT"))
    devices.forEach { device ->
        println(
            "%-18s %-12s %-24s %s".format(
                device.serial,
                device.state,
                device.model.ifBlank { "—" },
                device.product.ifBlank { "—" },
            )
        )
    }
}

internal fun doctor(adb: Adb, inspector: DeviceInspector, options: Options) {
    val selected = inspector.select(options.serial)
    val device = inspector.inspect(selected)
    val scanner = DeviceScanner(adb)
    val packages = scanner.listPackages(device.serial)
    val canReadApks = scanner.canReadApkEntries(device.serial)
    val box = Ui.Box()
    box.top("LUMEN doctor")
    box.line()
    box.row("主机", Platform.describe())
    box.row("adb", Platform.findAdb() ?: "未找到")
    box.line()
    box.divider("设备")
    box.line()
    box.row("型号", "${device.displayName}  " + Ui.dim(maskSerial(device.serial)))
    box.row("系统", "Android ${device.androidRelease}  " + Ui.dim("API ${device.sdk}"))
    box.row("架构", device.abi)
    val thirdPartyCount = packages.count { !it.isSystem }
    box.row("应用", "$thirdPartyCount 个第三方 / 共 ${packages.size} 个")
    box.line()
    box.divider("状态")
    box.line()
    if (canReadApks) box.line("${Ui.ok} 可以开始扫描：lumen scan")
    else box.line("${Ui.warn} 设备缺少 unzip，无法读取 APK 内容；这是 ROM 限制")
    box.bottom()
}

internal fun scan(adb: Adb, inspector: DeviceInspector, options: Options) {
    val selected = inspector.select(options.serial)
    val device = inspector.inspect(selected)
    val scanner = DeviceScanner(adb)
    if (!scanner.canReadApkEntries(device.serial)) {
        throw CliError(
            "设备缺少 unzip，无法执行无拉包 APK 扫描",
            "该设备 ROM 不完整；请先运行 lumen doctor，后续可增加本地拉包回退。",
        )
    }
    val allPackages = scanner.listPackages(device.serial)
    val selection = selectScanPackages(allPackages, options.packageName, options.includeSystem)
    val packages = selection.packages
    if (packages.isEmpty()) {
        if (selection.thirdPartyOnly && selection.skippedSystemCount > 0) {
            throw CliError(
                "没有找到第三方应用（设备上共有 ${selection.skippedSystemCount} 个系统应用）",
                "如需扫描全部系统应用，请加上 --all。",
            )
        }
        val detail = options.packageName ?: "全部应用"
        throw CliError("没有找到匹配的应用：$detail")
    }

    Ui.section("扫描")
    Ui.row("设备", "${device.displayName} ${Ui.dim("· Android ${device.androidRelease}")}")
    Ui.row("范围", formatScanScope(selection))
    Ui.row("输出", options.output.path)
    println()

    val beam = Ui.Beam(packages.size, "扫描")
    val useCache = !options.noCache && System.getenv("LUMEN_NO_CACHE") != "1"
    val result = scanner.scan(
        device = device,
        packages = packages,
        useCache = useCache,
    ) { progress ->
        beam.update(progress.completed, progress.phase)
    }
    beam.commit()
    println()

    val scopeWarning = if (selection.thirdPartyOnly && selection.skippedSystemCount > 0) {
        "仅扫第三方应用（跳过 ${selection.skippedSystemCount} 个系统应用），全机请加 --all"
    } else null
    val failed = result.failedPackages.size
    val retryHint = if (failed > 0) {
        "请检查手机连接，使用相同选项重新运行 lumen scan。" +
            if (useCache) "可复用已缓存且未变更的安装包分析结果。" else ""
    } else null
    val allWarnings = result.globalWarnings + listOfNotNull(scopeWarning, retryHint)

    val risks = result.apps.mapNotNull(RiskPolicy::assess)
    val files = ReportWriter.write(
        outputDir = options.output,
        device = device,
        packages = packages,
        scannedPackages = result.completedPackages.size,
        failedPackages = result.failedPackages,
        apps = result.apps,
        risks = risks,
        warnings = allWarnings,
    )

    val review = risks.count { it.level == dev.lumen.RiskLevel.REVIEW }
    val llmApps = result.apps.count { it.hasLlmEvidence }
    val llm = result.apps.filter { it.verdict?.isLlm == true }

    val box = Ui.Box()
    box.top("LUMEN $TOOL_VERSION")
    box.line()
    box.line("${Ui.bold(device.displayName)}  " + Ui.dim("Android ${device.androidRelease} (API ${device.sdk}) · ${device.abi} · ${maskSerial(device.serial)}"))
    val scopeLabel = if (selection.thirdPartyOnly) "${packages.size} 个第三方应用" else "${packages.size} 个应用"
    box.line(Ui.dim("深度扫描 · 读取 $scopeLabel 的 APK 内容"))
    box.line()
    box.divider("结果")
    box.line()
    box.row("完成", "${result.completedPackages.size} / ${packages.size}")
    box.row("失败", if (failed > 0) Ui.red("$failed 个应用") else Ui.dim("0"))
    box.row("有线索", "${result.apps.count { it.hasScanClues }} 个应用")
    box.row("LLM 候选", if (llmApps > 0) Ui.amber("$llmApps 个") else Ui.dim("0"))
    box.row("建议复核", if (review > 0) Ui.amber("$review 个") else Ui.dim("0"))
    box.line()
    if (llm.isNotEmpty()) {
        box.divider("LLM 证据")
        box.line()
        box.line(Ui.dim("点亮越多，证据越深；不代表正在运行"))
        llm.sortedByDescending { it.verdict?.stage?.rank ?: 0 }.take(8).forEach { app ->
            val name = app.displayName?.takeIf { it.isNotBlank() }
            val incomplete = if (app.packageName in result.failedPackages) Ui.amber("未完成 ") else ""
            val cell = incomplete + if (name != null) Ui.bold(name) + " " + Ui.dim(app.packageName) else app.packageName
            val ladder = Ui.ladder(app.verdict!!.stage)
            val nameWidth = (box.width - 4 - Ui.visibleWidth(ladder) - 2).coerceIn(14, 38)
            box.line(Ui.padAnsi(cell, nameWidth) + "  " + ladder)
        }
        if (llm.size > 8) box.line(Ui.dim("…另有 ${llm.size - 8} 个"))
        box.line()
    }
    box.divider("报告")
    box.line()
    box.line(Ui.dim("目录  ") + options.output.absolutePath)
    box.line(Ui.dim("文件  ") + "report.md · report.json · blind-spots.md")
    box.bottom()

    allWarnings.forEach { Ui.caution(it) }
    println()
    if (failed > 0) {
        Ui.note("未完成的应用只保留已读到的线索。失败清单见 report.md。")
    } else if (llm.isEmpty()) {
        Ui.note("可见范围内没有 LLM 候选。普通 ADB 读不到 /data/data，这不等于设备上没有。")
    } else {
        Ui.note("lumen plan 可以把建议复核的应用生成可回滚的后台限制计划。")
    }
    dev.lumen.platform.Notifier.send(
        if (failed > 0) "LUMEN 扫描未全部完成" else "LUMEN 扫描完成",
        "成功 ${result.completedPackages.size} 个，失败 $failed 个，LLM 候选 $llmApps，建议复核 $review。报告：${files.markdown.name}",
    )
}

private fun parse(args: List<String>): Options {
    var serial: String? = null
    var output = File("lumen-out")
    var packageName: String? = null
    var includeSystem = false
    var iosHost = "127.0.0.1"
    var iosPort = 2222
    var iosUser = "root"
    var iosIdentity: String? = null
    var iosKnownHosts: String? = null
    var yes = false
    var noCache = false
    val positionals = mutableListOf<String>()

    var index = 0
    while (index < args.size) {
        when (val arg = args[index]) {
            "--serial" -> serial = requireValue(args, ++index, "--serial")
            "--out" -> output = File(requireValue(args, ++index, "--out"))
            "--pkg" -> packageName = requireValue(args, ++index, "--pkg")
            "--host" -> iosHost = requireValue(args, ++index, "--host")
            "--port" -> {
                val value = requireValue(args, ++index, "--port")
                iosPort = value.toIntOrNull() ?: throw CliError("--port 必须是整数")
            }
            "--user" -> iosUser = requireValue(args, ++index, "--user")
            "--identity" -> iosIdentity = requireValue(args, ++index, "--identity")
            "--known-hosts" -> iosKnownHosts = requireValue(args, ++index, "--known-hosts")
            "--yes", "-y" -> yes = true
            "--no-cache" -> noCache = true
            "--all" -> includeSystem = true
            else -> {
                if (arg.startsWith("-")) throw CliError("未知选项：$arg")
                positionals += arg
            }
        }
        index++
    }

    if (positionals.isEmpty()) throw CliError("缺少命令")
    if (positionals.first() !in supportedCommands) throw CliError("未知命令：${positionals.first()}")
    val command = if (positionals.first() == "ios") {
        val subcommand = positionals.getOrNull(1)
            ?: throw CliError("缺少 iOS 子命令", "可用：lumen ios setup、lumen ios doctor 或 lumen ios scan")
        if (positionals.size > 2) {
            throw CliError("多余参数：${positionals.drop(2).joinToString(" ")}")
        }
        "ios:$subcommand"
    } else {
        val takesTarget = positionals.first() in setOf("apply", "rollback", "plan")
        if (positionals.size > 1 && !takesTarget) throw CliError("多余参数：${positionals.drop(1).joinToString(" ")}")
        if (positionals.size > 2) throw CliError("多余参数：${positionals.drop(2).joinToString(" ")}")
        positionals.first()
    }
    return Options(
        command = command,
        serial = serial,
        output = output,
        packageName = packageName,
        includeSystem = includeSystem,
        iosHost = iosHost,
        iosPort = iosPort,
        iosUser = iosUser,
        iosIdentity = iosIdentity,
        iosKnownHosts = iosKnownHosts,
        yes = yes,
        noCache = noCache,
        positionals = positionals.drop(1),
    )
}

private fun requireValue(args: List<String>, index: Int, flag: String): String =
    args.getOrNull(index)?.takeUnless { it.startsWith("--") }
        ?: throw CliError("$flag 缺少参数")

private fun usage() {
    Ui.banner(TOOL_VERSION)
    println(
        """

          开始使用
            lumen                          进入交互向导（装 adb → 等插线 → 扫描 → 可选缓解）
            lumen setup                    检查 adb 和设备，并可直接开始扫描
            lumen scan                     扫描已连接的 Android 手机（默认仅第三方应用）
            lumen doctor                   只检查设备和环境，不扫描

          缓解与回滚（仅 Android，只做可回滚的后台限制）
            lumen plan  [目录]             读取上次扫描结果，生成计划，不碰设备
            lumen apply [目录]             确认后执行，逐项复查，写回滚记录
            lumen rollback [目录]          按记录恢复到修改前的值

          越狱 iOS（进阶 / root SSH）
            lumen ios setup                检查 ssh、iproxy、USB 隧道与越狱设备
            lumen ios doctor               只检查越狱 iOS 连接状态，不扫描
            lumen ios scan                 深度扫描越狱 iOS 应用与数据容器

          其他
            lumen devices                  列出 Android 设备

          常用选项
            --serial <编号>                多台设备时指定一台
            --pkg <包名>                   只扫一个应用
            --all                          全机排查（包含系统应用）
            --out <目录>                   输出目录，默认 lumen-out
            --no-cache                     忽略本地缓存，强制重新扫描
            --yes                          跳过确认（脚本用）
            --identity <私钥>              iOS SSH 免密私钥路径
            --host / --port / --user       iOS SSH 地址（默认 root@127.0.0.1:2222）

          扫描默认只读，不执行第三方模型；只有 apply 和 rollback 会写设备，且都会先确认。
        """.trimIndent()
    )
}
