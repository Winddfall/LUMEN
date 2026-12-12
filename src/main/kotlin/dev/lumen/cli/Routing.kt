package dev.lumen.cli

import dev.lumen.TOOL_VERSION
import dev.lumen.adb.Adb
import dev.lumen.device.DetectedDevice
import dev.lumen.device.DeviceInspector
import dev.lumen.device.Os
import dev.lumen.device.Router
import dev.lumen.platform.Platform

/** Detects Android devices for `scan` / `doctor`; jailbroken iOS uses the explicit `ios` command. */
internal fun routedCommand(options: Options, command: String) {
    Ui.forcePlain = options.plain

    val adbPath = Platform.findAdb(options.adb)
    val detection = Router.detectAndroid(adbPath?.let { Adb(it) })

    when (val choice = Router.choose(detection, options.serial)) {
        is Router.Choice.One -> dispatch(choice.device, options, command, adbPath)
        is Router.Choice.Many -> {
            Ui.problem(
                "连着 ${choice.devices.size} 台设备，不知道扫哪一台",
                listOf("用 --serial <编号> 指定，编号见下表。") +
                    choice.devices.map { "${it.os.label}  ${it.id}  ${it.name}" },
            )
            throw SilentExit(2)
        }
        is Router.Choice.NotReady -> notReady(choice.device)
        is Router.Choice.None -> noDevice(detection, adbPath != null, choice.why)
    }
}

private fun dispatch(device: DetectedDevice, options: Options, command: String, adbPath: String?) {
    Ui.banner(TOOL_VERSION)
    Ui.good("检测到 ${device.os.label} 设备：${Ui.bold(device.name)} ${Ui.dim(listOf(device.detail, device.id).filter { it.isNotBlank() }.joinToString(" · "))}")
    val path = adbPath ?: throw CliError("没有找到 adb", "运行 lumen setup 自动安装。")
    val adb = Adb(path)
    val inspector = DeviceInspector(adb)
    val pinned = options.copy(serial = device.id)
    if (command == "scan") scan(adb, inspector, pinned) else doctor(adb, inspector, pinned)
}

private fun notReady(device: DetectedDevice) {
    when {
        device.os == Os.ANDROID && device.state == "unauthorized" -> Ui.problem(
            "${device.name} 还没授权这台电脑",
            listOf(
                "解锁手机，看屏幕上是否弹出「允许 USB 调试吗？」，勾选「一律允许」后点允许。",
                "没有弹窗：拔掉数据线，到开发者选项里点「撤销 USB 调试授权」，再重新插上。",
                "再运行一次 lumen scan。",
            ),
        )
        device.os == Os.ANDROID && device.state == "offline" -> Ui.problem(
            "${device.name} 处于离线状态",
            listOf("换一根能传数据的线，或换个 USB 口。", "运行 adb kill-server 后重新插拔。", "手机上关掉再重新开启 USB 调试。"),
        )
        else -> Ui.problem(
            "${device.name} 状态异常：${device.state}",
            listOf("运行 adb devices -l 查看原始状态。", "重新插拔数据线后再试。"),
        )
    }
    throw SilentExit(1)
}

private fun noDevice(detection: dev.lumen.device.Detection, haveAdb: Boolean, why: String?) {
    val steps = mutableListOf<String>()
    if (why != null) steps += why
    if (!haveAdb) steps += "还没有 adb：先运行 lumen setup，它会自动下载。"
    steps += "Android：设置 → 关于手机，连点「版本号」7 次开启开发者模式；再到开发者选项里打开「USB 调试」。"
    steps += "插上数据线后，手机上选「文件传输」模式，并在弹窗里允许这台电脑。"
    steps += "多数充电线不能传数据，没反应时先换一根线。"
    Ui.problem("没有检测到可扫描的手机", steps)
    throw SilentExit(1)
}

internal class SilentExit(val code: Int) : Exception()
