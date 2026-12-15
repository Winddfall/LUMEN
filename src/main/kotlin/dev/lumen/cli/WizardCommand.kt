package dev.lumen.cli

import com.google.gson.Gson
import dev.lumen.DeviceLine
import dev.lumen.ScanReport
import dev.lumen.TOOL_VERSION
import dev.lumen.adb.Adb
import dev.lumen.device.DeviceInspector
import dev.lumen.platform.Setup
import dev.lumen.platform.SetupException
import dev.lumen.platform.ToolState
import dev.lumen.remediation.Executor
import dev.lumen.remediation.Journal
import dev.lumen.remediation.Planner
import java.io.File
import java.time.OffsetDateTime

private const val DEFAULT_WAIT_SECONDS = 180L
private const val POLL_INTERVAL_MS = 1_500L

internal fun defaultWizardOptions(): Options = Options(
    command = "wizard",
    serial = null,
    output = File("lumen-out"),
    packageName = null,
    includeSystem = false,
    iosHost = "127.0.0.1",
    iosPort = 2222,
    iosUser = "root",
    iosIdentity = null,
    iosKnownHosts = null,
    yes = false,
    noCache = false,
    positionals = emptyList(),
)

/**
 * Interactive end-to-end wizard launched by bare `lumen` (or `lumen wizard`):
 * 1. Check / auto-install adb
 * 2. Check device, or print USB debugging guide and wait up to 180s for plug-in & authorization
 * 3. Confirm and run scan
 * 4. If reversible background restrictions are available, show plan and optionally apply (with rollback)
 */
internal fun wizardCommand(options: Options) {
    Ui.banner(TOOL_VERSION)

    // Step 1: Ensure adb is available.
    var adbStatus = Setup.inspectAdb()
    if (adbStatus.state == ToolState.MISSING) {
        renderSetup(adbStatus, emptyList(), title = "LUMEN 向导")
        if (!confirmDefaultYes("下载 Google 官方 platform-tools（约 15 MB）到 ~/.lumen/tools ？", options.yes)) {
            Ui.caution("已跳过。之后可随时运行 lumen 重新进入向导。")
            return
        }
        try {
            val path = Setup.installAdb { Ui.note(it) }
            Ui.good("adb 已安装：${path.absolutePath}")
            adbStatus = Setup.inspectAdb()
        } catch (error: SetupException) {
            throw CliError(error.message, error.hint)
        }
    }

    val adbPath = adbStatus.path ?: throw CliError("没有找到 adb", "请重新运行 lumen 安装 platform-tools。")
    val adb = Adb(adbPath)

    // Step 2: Check device; if not ready yet, guide the user and wait up to 180s.
    var devices = adb.devices()
    var readyDevices = selectReadyDevices(devices, options.serial)
    if (readyDevices.isEmpty()) {
        renderSetup(adbStatus, devices, offerScan = false, title = "LUMEN 向导")
        println()
        Ui.note("正在等待手机连接并授权（最多 $DEFAULT_WAIT_SECONDS 秒，按 Ctrl+C 退出）…")
        val found = waitForReadyDevice(
            timeoutMs = DEFAULT_WAIT_SECONDS * 1_000L,
            pollIntervalMs = POLL_INTERVAL_MS,
            initialState = setupDeviceState(devices),
            listDevices = { adb.devices() },
            serial = options.serial,
            onStateChange = { newState ->
                when (newState) {
                    SetupDeviceState.AUTHORIZE -> Ui.caution("已检测到手机，请在手机屏幕上勾选「一律允许」并点「允许」…")
                    SetupDeviceState.OFFLINE -> Ui.caution("手机当前处于离线状态，请重插数据线或重新开关 USB 调试…")
                    SetupDeviceState.CONNECT -> Ui.note("设备已断开，继续等待连接…")
                    SetupDeviceState.READY -> Unit
                }
            },
        )
        if (found.isEmpty()) {
            Ui.caution("等待超时（$DEFAULT_WAIT_SECONDS 秒内未检测到已授权的 Android 设备）。请检查数据线和 USB 调试后重试 lumen。")
            return
        }
        readyDevices = found
        devices = found
    }

    val target = chooseWizardDevice(readyDevices, options.yes) ?: return
    val label = target.model.ifBlank { target.product }.ifBlank { "Android 设备" }
    Ui.good("已就绪：${Ui.bold(label)} ${Ui.dim(maskSerial(target.serial))}")
    println()

    // Step 3: Confirm and scan.
    if (!confirmDefaultYes("开始扫描并生成报告？", options.yes)) {
        Ui.note("已取消扫描。之后可直接运行 lumen 或 lumen scan。")
        return
    }

    val inspector = DeviceInspector(adb)
    val pinned = options.copy(command = "scan", serial = target.serial)
    scan(adb, inspector, pinned)

    // Step 4: If reversible remediation actions exist, show plan and offer to apply.
    offerWizardRemediation(adb, target.serial, options)
}

internal fun selectReadyDevices(devices: List<DeviceLine>, serial: String?): List<DeviceLine> =
    devices.filter { line ->
        line.state == "device" && (serial == null || line.serial == serial)
    }

internal fun waitForReadyDevice(
    timeoutMs: Long,
    pollIntervalMs: Long,
    initialState: SetupDeviceState,
    listDevices: () -> List<DeviceLine>,
    serial: String? = null,
    onStateChange: (SetupDeviceState) -> Unit = {},
    sleep: (Long) -> Unit = Thread::sleep,
    clock: () -> Long = System::currentTimeMillis,
): List<DeviceLine> {
    val deadline = clock() + timeoutMs
    var lastState = initialState
    while (clock() < deadline) {
        sleep(pollIntervalMs)
        val devices = listDevices()
        val ready = selectReadyDevices(devices, serial)
        if (ready.isNotEmpty()) return ready
        val state = setupDeviceState(devices)
        if (state != lastState) {
            onStateChange(state)
            lastState = state
        }
    }
    return emptyList()
}

private fun chooseWizardDevice(ready: List<DeviceLine>, assumeYes: Boolean): DeviceLine? {
    if (ready.size == 1) return ready.single()
    if (assumeYes) return ready.first()
    Ui.section("检测到多台设备")
    ready.forEachIndexed { idx, d ->
        val name = d.model.ifBlank { d.product }.ifBlank { "Android 设备" }
        println("    ${Ui.bold("${idx + 1}.")} $name  ${Ui.dim(d.serial)}")
    }
    print("  ${Ui.amber("?")} 请选择要扫描的设备编号 [1-${ready.size}] ")
    System.out.flush()
    val pick = readlnOrNull()?.trim()?.toIntOrNull()
    if (pick == null || pick !in 1..ready.size) {
        Ui.caution("无效选择，已取消。")
        return null
    }
    return ready[pick - 1]
}

private fun offerWizardRemediation(adb: Adb, serial: String, options: Options) {
    val reportFile = File(options.output, "report.json")
    if (!reportFile.isFile) return
    val report = try {
        Gson().fromJson(reportFile.readText(), ScanReport::class.java)
    } catch (_: Exception) {
        return
    }
    val plan = Planner.build(
        apps = report.apps,
        risks = report.risks,
        deviceSerial = report.device.serial,
        deviceModel = report.device.displayName,
        createdAt = OffsetDateTime.now().toString(),
    )
    if (plan.actions.isEmpty()) return

    Journal.writePlan(options.output, plan)
    println()
    printPlan(plan)
    println()
    val appCount = plan.actions.map { it.packageName }.distinct().size
    if (!confirm("对以上 $appCount 个应用执行可回滚的后台限制？（执行前记录原值，随时可用 lumen rollback 恢复）", options.yes)) {
        Ui.note("已跳过处置，设备保持只读未改动。之后可随时运行 lumen apply ${options.output.path}。")
        return
    }
    executePlan(options.output, plan, Executor(adb, serial), serial)
}

private fun confirmDefaultYes(question: String, assumeYes: Boolean): Boolean {
    if (assumeYes) return true
    print("  ${Ui.amber("?")} $question ${Ui.dim("[Y/n]")} ")
    System.out.flush()
    return readConfirmation(question, assumeYes = false, defaultYes = true)
}
