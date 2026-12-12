package dev.lumen.cli

import dev.lumen.DeviceLine
import dev.lumen.TOOL_VERSION
import dev.lumen.adb.Adb
import dev.lumen.platform.Setup
import dev.lumen.platform.SetupException
import dev.lumen.platform.ToolState
import dev.lumen.platform.ToolStatus

internal fun setupCommand(options: Options) {
    Ui.banner(TOOL_VERSION)
    val adb = Setup.inspectAdb(options.adb)

    if (adb.state == ToolState.READY) {
        inspectDeviceAndOfferScan(options, adb)
        return
    }

    renderSetup(adb, emptyList())
    if (!confirm("下载 Google 官方 platform-tools（约 15 MB）到 ~/.lumen/tools ？", options.yes)) {
        Ui.caution("已跳过。之后可再次运行 lumen setup。")
        return
    }
    try {
        val path = Setup.installAdb { Ui.note(it) }
        Ui.good("adb 已安装：${path.absolutePath}")
        val installed = Setup.inspectAdb(options.adb)
        inspectDeviceAndOfferScan(options, installed)
    } catch (error: SetupException) {
        throw CliError(error.message, error.hint)
    }
}

private fun inspectDeviceAndOfferScan(options: Options, adb: ToolStatus) {
    val devices = Adb(adb.path!!).devices()
    val connection = setupDeviceState(devices)
    val offerScan = connection == SetupDeviceState.READY &&
        devices.count { it.state == "device" } == 1 &&
        (options.yes || canPrompt())

    renderSetup(adb, devices, offerScan)
    if (offerScan && readConfirmation("开始扫描并生成报告?", options.yes, defaultYes = true)) {
        routedCommand(options.copy(command = "scan"), "scan")
    } else if (offerScan) {
        Ui.caution("已取消扫描。之后可运行 lumen scan。")
    }
}

internal enum class SetupDeviceState { READY, AUTHORIZE, OFFLINE, CONNECT }

internal fun setupDeviceState(devices: List<DeviceLine>): SetupDeviceState = when {
    devices.any { it.state == "device" } -> SetupDeviceState.READY
    devices.any { it.state == "unauthorized" } -> SetupDeviceState.AUTHORIZE
    devices.any { it.state == "offline" } -> SetupDeviceState.OFFLINE
    else -> SetupDeviceState.CONNECT
}

internal fun setupDeviceIndicator(state: SetupDeviceState): String = when (state) {
    SetupDeviceState.READY -> Ui.ok
    SetupDeviceState.AUTHORIZE, SetupDeviceState.OFFLINE -> Ui.warn
    SetupDeviceState.CONNECT -> Ui.bad
}

private fun renderSetup(adb: ToolStatus, devices: List<DeviceLine>, offerScan: Boolean = false) {
    val box = Ui.Box(SETUP_BOX_WIDTH)
    box.top("LUMEN setup")
    box.line()
    box.line(toolState(adb.state) + "  " + Ui.padCjk("adb", 8) + describes(adb.state))

    if (adb.state == ToolState.MISSING) {
        box.divider("下一步")
        box.line()
        box.wrap("先安装 adb，LUMEN 才能检查 Android 手机。").forEach(box::line)
        box.bottom()
        return
    }

    val connection = setupDeviceState(devices)
    box.line(connectionLine(connection, devices))
    box.divider("下一步")
    box.line()
    when (connection) {
        SetupDeviceState.READY -> renderReadySteps(box, devices, offerScan)
        SetupDeviceState.AUTHORIZE -> renderAuthorizationSteps(box)
        SetupDeviceState.OFFLINE -> renderOfflineSteps(box)
        SetupDeviceState.CONNECT -> renderConnectSteps(box)
    }
    box.bottom()
}

private const val SETUP_BOX_WIDTH = 64

private fun connectionLine(state: SetupDeviceState, devices: List<DeviceLine>): String {
    val name = devices.firstOrNull()?.model?.ifBlank { null } ?: devices.firstOrNull()?.product?.ifBlank { null }
    val detail = name?.let { "  " + Ui.dim(it) }.orEmpty()
    val text = when (state) {
        SetupDeviceState.READY -> "已检测到 Android 手机$detail"
        SetupDeviceState.AUTHORIZE -> "已连接手机，但尚未授权这台电脑"
        SetupDeviceState.OFFLINE -> "已连接手机，但当前处于离线状态"
        SetupDeviceState.CONNECT -> "未检测到 Android 手机"
    }
    return setupDeviceIndicator(state) + "  " + Ui.padCjk("设备", 8) + text
}

private fun renderReadySteps(box: Ui.Box, devices: List<DeviceLine>, offerScan: Boolean) {
    if (devices.count { it.state == "device" } > 1) {
        box.line("检测到多台设备。先运行 " + Ui.bold("lumen devices") + " 查看编号。")
        box.line("再用 " + Ui.bold("lumen scan --serial <编号>") + " 指定要扫描的手机。")
    } else if (offerScan) {
        box.line(Ui.amber("?") + " 开始扫描并生成报告? " + Ui.dim("[Y/n]"))
    } else {
        box.line("运行 " + Ui.bold("lumen scan") + " 开始扫描。")
    }
}

private fun renderAuthorizationSteps(box: Ui.Box) {
    numberedStep(box, 1, "解锁手机，查看「允许 USB 调试吗？」弹窗。")
    numberedStep(box, 2, "勾选「一律允许使用这台计算机进行调试」，然后点「允许」。")
    numberedStep(box, 3, "没有弹窗时，撤销 USB 调试授权，再重新插线。")
    box.line()
    box.line("完成后运行 " + Ui.bold("lumen scan") + "。")
}

private fun renderOfflineSteps(box: Ui.Box) {
    numberedStep(box, 1, "拔掉数据线，重新插紧，或换一个 USB 口。")
    numberedStep(box, 2, "关闭再开启手机的 USB 调试。")
    numberedStep(box, 3, "仍无反应时，换一根支持数据传输的线。")
    box.line()
    box.line("完成后运行 " + Ui.bold("lumen scan") + "。")
}

private fun renderConnectSteps(box: Ui.Box) {
    box.wrap("按顺序检查，完成后重新运行 lumen setup。").forEach(box::line)
    box.line()

    numberedStep(
        box,
        1,
        "开启开发者模式",
        listOf(
            "设置 → 关于手机，连点「版本号」7 次。",
        ),
    )
    box.line()

    numberedStep(
        box,
        2,
        "开启 USB 调试",
        listOf(
            "设置 → 系统 → 开发者选项 → USB 调试。",
        ),
    )
    box.line()

    numberedStep(
        box,
        3,
        "插线并允许调试",
        listOf(
        "手机弹窗出现后，勾选「一律允许使用这台计算机进行调试」，再点「允许」。",
        "如果弹出「USB已连接」，点击「管理文件」。"
        ),
    )
    box.line()

    numberedStep(
        box,
        4,
        "仍然没有反应",
        listOf("换一根支持数据传输的 USB 线，或换一个 USB 口。"),
    )
}

private fun numberedStep(box: Ui.Box, number: Int, title: String, details: List<String> = emptyList()) {
    box.line("$number. $title")
    details.forEach { detail -> box.wrap(detail, prefix = "   ").forEach(box::line) }
}

private fun toolState(state: ToolState): String = when (state) {
    ToolState.READY -> Ui.ok
    ToolState.MISSING -> Ui.bad
}

private fun describes(state: ToolState): String = when (state) {
    ToolState.READY -> Ui.dim("已安装，可以扫描 Android")
    ToolState.MISSING -> Ui.dim("未安装，下载 platform-tools 后使用")
}

