package dev.lumen.cli

import dev.lumen.DeviceInfo
import dev.lumen.TOOL_VERSION
import dev.lumen.ios.IosScanner
import dev.lumen.ios.IosSsh
import dev.lumen.ios.IosSshException
import dev.lumen.ios.SshConfig
import dev.lumen.platform.Platform
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

internal enum class IosSetupState {
    READY,
    MISSING_SSH,
    MISSING_IPROXY,
    MISSING_IDENTITY,
    TUNNEL_CLOSED,
    AUTH_FAILED,
    DEVICE_NOT_READY,
}

internal data class IosSetupSnapshot(
    val sshPath: String?,
    val iproxyPath: String?,
    val host: String,
    val port: Int,
    val user: String,
    val identity: String?,
    val loopback: Boolean,
    val tunnelOpen: Boolean?,
    val device: DeviceInfo?,
    val state: IosSetupState,
    val errorMessage: String? = null,
    val errorHint: String? = null,
)

internal fun isLoopbackHost(host: String): Boolean {
    val normalized = host.trim().lowercase()
    return normalized == "127.0.0.1" || normalized == "localhost" || normalized == "::1"
}

internal fun classifyIosSetupFailure(message: String, hint: String): IosSetupState {
    val combined = "$message\n$hint".lowercase()
    return when {
        "私钥不存在" in combined -> IosSetupState.MISSING_IDENTITY
        "permission denied" in combined ||
            "publickey" in combined ||
            "认证" in combined ||
            "免密" in combined ||
            "私钥" in combined -> IosSetupState.AUTH_FAILED
        "connection refused" in combined ||
            "iproxy" in combined && "无法通过 ssh" in combined -> IosSetupState.TUNNEL_CLOSED
        else -> IosSetupState.DEVICE_NOT_READY
    }
}

internal fun iosSetupCommand(options: Options) {
    Ui.banner(TOOL_VERSION)
    val snapshot = inspectIosEnvironment(options)
    val offerScan = snapshot.state == IosSetupState.READY && (options.yes || canPrompt())

    renderIosSetup(snapshot, offerScan)
    if (offerScan && readConfirmation("开始扫描并生成报告?", options.yes, defaultYes = true)) {
        runIos(options.copy(command = "ios:scan"))
    } else if (offerScan) {
        Ui.caution("已取消扫描。之后可运行 ${iosScanCommandHint(options)}。")
    }
}

internal fun inspectIosEnvironment(
    options: Options,
    findSsh: () -> String? = Platform::findSsh,
    findIproxy: () -> String? = Platform::findIproxy,
    probePort: (String, Int) -> Boolean = ::probeTcpPort,
    probeDevice: (SshConfig) -> DeviceInfo = { config -> IosScanner(IosSsh(config)).inspectDevice() },
): IosSetupSnapshot {
    val sshPath = findSsh()
    val iproxyPath = findIproxy()
    val loopback = isLoopbackHost(options.iosHost)

    if (sshPath == null) {
        return IosSetupSnapshot(
            sshPath = null,
            iproxyPath = iproxyPath,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = options.iosIdentity,
            loopback = loopback,
            tunnelOpen = null,
            device = null,
            state = IosSetupState.MISSING_SSH,
        )
    }

    if (loopback && iproxyPath == null) {
        return IosSetupSnapshot(
            sshPath = sshPath,
            iproxyPath = null,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = options.iosIdentity,
            loopback = true,
            tunnelOpen = null,
            device = null,
            state = IosSetupState.MISSING_IPROXY,
        )
    }

    val identity = options.iosIdentity
    if (identity != null && !File(identity).isFile) {
        return IosSetupSnapshot(
            sshPath = sshPath,
            iproxyPath = iproxyPath,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = identity,
            loopback = loopback,
            tunnelOpen = null,
            device = null,
            state = IosSetupState.MISSING_IDENTITY,
            errorMessage = "SSH 私钥不存在：$identity",
            errorHint = "检查 --identity 路径，或先生成免密密钥对。",
        )
    }

    val tunnelOpen = probePort(options.iosHost, options.iosPort)
    if (!tunnelOpen) {
        return IosSetupSnapshot(
            sshPath = sshPath,
            iproxyPath = iproxyPath,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = identity,
            loopback = loopback,
            tunnelOpen = false,
            device = null,
            state = IosSetupState.TUNNEL_CLOSED,
        )
    }

    val config = SshConfig(
        host = options.iosHost,
        port = options.iosPort,
        user = options.iosUser,
        identity = identity,
        knownHosts = options.iosKnownHosts,
    )
    return try {
        val device = probeDevice(config)
        IosSetupSnapshot(
            sshPath = sshPath,
            iproxyPath = iproxyPath,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = identity,
            loopback = loopback,
            tunnelOpen = true,
            device = device,
            state = IosSetupState.READY,
        )
    } catch (error: IosSshException) {
        IosSetupSnapshot(
            sshPath = sshPath,
            iproxyPath = iproxyPath,
            host = options.iosHost,
            port = options.iosPort,
            user = options.iosUser,
            identity = identity,
            loopback = loopback,
            tunnelOpen = true,
            device = null,
            state = classifyIosSetupFailure(error.message, error.hint),
            errorMessage = error.message,
            errorHint = error.hint,
        )
    }
}

private fun probeTcpPort(host: String, port: Int): Boolean =
    try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), 1_500)
            true
        }
    } catch (_: Exception) {
        false
    }

private fun renderIosSetup(snapshot: IosSetupSnapshot, offerScan: Boolean) {
    val box = Ui.Box(IOS_SETUP_BOX_WIDTH)
    box.top("LUMEN iOS setup")
    box.line()
    if (snapshot.sshPath == null) box.line(sshStatusLine(snapshot))
    box.line(iproxyStatusLine(snapshot))
    box.line(tunnelStatusLine(snapshot))
    box.line(iosDeviceStatusLine(snapshot))
    box.divider("下一步")
    box.line()

    when (snapshot.state) {
        IosSetupState.READY -> renderIosReadySteps(box, snapshot, offerScan)
        IosSetupState.MISSING_SSH -> renderMissingSshSteps(box)
        IosSetupState.MISSING_IPROXY -> renderMissingIproxySteps(box)
        IosSetupState.MISSING_IDENTITY -> renderMissingIdentitySteps(box, snapshot)
        IosSetupState.TUNNEL_CLOSED -> renderTunnelClosedSteps(box, snapshot)
        IosSetupState.AUTH_FAILED -> renderAuthFailedSteps(box, snapshot)
        IosSetupState.DEVICE_NOT_READY -> renderDeviceNotReadySteps(box, snapshot)
    }
    box.bottom()
}

private const val IOS_SETUP_BOX_WIDTH = 64

private fun sshStatusLine(snapshot: IosSetupSnapshot): String {
    val icon = if (snapshot.sshPath != null) Ui.ok else Ui.bad
    val text = if (snapshot.sshPath != null) {
        Ui.dim("已安装")
    } else {
        Ui.dim("未找到，需要 OpenSSH 客户端")
    }
    return "$icon  ${Ui.padCjk("ssh", 10)}$text"
}

private fun iproxyStatusLine(snapshot: IosSetupSnapshot): String {
    val (icon, text) = when {
        snapshot.iproxyPath != null -> Ui.ok to Ui.dim("已安装，可用于 USB 端口转发")
        !snapshot.loopback -> Ui.ok to Ui.dim("直连远程地址，无需 iproxy")
        else -> Ui.bad to Ui.dim("未安装，USB 连接越狱设备需要它")
    }
    return "$icon  ${Ui.padCjk("iproxy", 10)}$text"
}

private fun tunnelStatusLine(snapshot: IosSetupSnapshot): String {
    val target = "${snapshot.host}:${snapshot.port}"
    val (icon, text) = when (snapshot.tunnelOpen) {
        true -> Ui.ok to "$target " + Ui.dim("已连通")
        false -> Ui.bad to "$target " + Ui.dim("未连通")
        null -> Ui.warn to Ui.dim("等待前置工具就绪")
    }
    return "$icon  ${Ui.padCjk("隧道", 10)}$text"
}

private fun iosDeviceStatusLine(snapshot: IosSetupSnapshot): String {
    val (icon, text) = when (snapshot.state) {
        IosSetupState.READY -> {
            val device = snapshot.device
            val detail = if (device != null) {
                "  " + Ui.dim("${device.model} · iOS/iPadOS ${device.androidRelease} · root")
            } else {
                ""
            }
            Ui.ok to "已就绪$detail"
        }
        IosSetupState.MISSING_IDENTITY -> Ui.bad to "指定的 SSH 私钥不存在"
        IosSetupState.AUTH_FAILED -> Ui.warn to "隧道已通，但 SSH 免密认证失败"
        IosSetupState.DEVICE_NOT_READY -> Ui.warn to (snapshot.errorMessage ?: "已连上 SSH，但设备未就绪")
        IosSetupState.MISSING_SSH,
        IosSetupState.MISSING_IPROXY,
        IosSetupState.TUNNEL_CLOSED,
        -> Ui.bad to Ui.dim("等待连接越狱 iOS 设备")
    }
    return "$icon  ${Ui.padCjk("iOS 设备", 10)}$text"
}

private fun renderIosReadySteps(box: Ui.Box, snapshot: IosSetupSnapshot, offerScan: Boolean) {
    if (offerScan) {
        box.line(Ui.amber("?") + " 开始扫描并生成报告? " + Ui.dim("[Y/n]"))
    } else {
        box.line("运行 " + Ui.bold(iosScanCommandHint(snapshot)) + " 开始扫描。")
    }
}

private fun renderMissingSshSteps(box: Ui.Box) {
    box.wrap("先安装 OpenSSH 客户端，再重新运行 lumen ios setup。").forEach(box::line)
    box.line()
    iosNumberedStep(
        box,
        1,
        "安装 ssh",
        listOf(
            if (Platform.isWindows) {
                "Windows：设置 → 系统 → 可选功能 → 安装「OpenSSH 客户端」。"
            } else {
                "macOS 自带 /usr/bin/ssh；Linux 可执行 sudo apt install openssh-client。"
            },
        ),
    )
}

private fun renderMissingIproxySteps(box: Ui.Box) {
    box.wrap("通过 USB 连接越狱 iOS 需要 iproxy 把设备 SSH 端口转发到本机。").forEach(box::line)
    box.line()
    iosNumberedStep(
        box,
        1,
        "安装 libimobiledevice / usbmuxd",
        listOf(
            when {
                Platform.isMac -> "macOS：brew install libimobiledevice"
                Platform.isWindows -> "Windows：安装 iTunes/Apple Devices 驱动，并使用 usbmuxd/iproxy（或改用 --host 走局域网 SSH）。"
                else -> "Debian / Ubuntu：sudo apt install libusbmuxd-tools"
            },
        ),
    )
    box.line()
    iosNumberedStep(
        box,
        2,
        "完成后重新运行",
        listOf("lumen ios setup"),
    )
}

private fun renderMissingIdentitySteps(box: Ui.Box, snapshot: IosSetupSnapshot) {
    iosNumberedStep(
        box,
        1,
        "检查私钥路径",
        listOf("当前指定路径不存在：${snapshot.identity}"),
    )
    box.line()
    iosNumberedStep(
        box,
        2,
        "或生成一把专用密钥并写入设备",
        listOf(
            "ssh-keygen -t ed25519 -f ~/.ssh/lumen_ipad -N \"\"",
            "通过 mobile + sudo 将公钥写入 /var/jb/var/root/.ssh/authorized_keys（或 /var/root/.ssh/authorized_keys，视设备 SSH 服务而定）。",
        ),
    )
}

private fun renderTunnelClosedSteps(box: Ui.Box, snapshot: IosSetupSnapshot) {
    box.wrap("按顺序检查，完成后重新运行 lumen ios setup。").forEach(box::line)
    box.line()
    iosNumberedStep(
        box,
        1,
        "确认设备已越狱并解锁",
        listOf("palera1n 属于半完美越狱，重启后需连电脑重新引导；建议使用 USB-A 转 Lightning 数据线。"),
    )
    box.line()
    if (snapshot.loopback) {
        iosNumberedStep(
            box,
            2,
            "在另一个终端启动 USB 端口转发",
            listOf(
                "iproxy ${snapshot.port} <设备SSH端口>   （例如 OpenSSH 常用 22，Dropbear 常用 44）",
            ),
        )
    } else {
        iosNumberedStep(
            box,
            2,
            "确认局域网 SSH 可达",
            listOf("检查设备 IP 与端口 ${snapshot.host}:${snapshot.port}，确认 SSH 服务正在运行。"),
        )
    }
    box.line()
    iosNumberedStep(
        box,
        3,
        "重新运行检查",
        listOf(iosSetupCommandHint(snapshot)),
    )
}

private fun renderAuthFailedSteps(box: Ui.Box, snapshot: IosSetupSnapshot) {
    box.wrap("LUMEN 使用非交互 SSH（BatchMode），需要先配好 root 公钥免密登录。").forEach(box::line)
    box.line()
    iosNumberedStep(
        box,
        1,
        "将本机公钥写入设备的 root 授权列表",
        listOf(
            "palera1n rootless 的 Sileo OpenSSH 读取 /var/jb/var/root/.ssh/authorized_keys（Dropbear 读取 /var/root/.ssh/authorized_keys）。",
            "若 root 密码登录被拒，可先用 mobile 账号登录再 sudo 写入，详见 README。",
        ),
    )
    box.line()
    iosNumberedStep(
        box,
        2,
        "带上 --identity 重新检查",
        listOf("lumen ios setup --identity ~/.ssh/lumen_ipad"),
    )
}

private fun renderDeviceNotReadySteps(box: Ui.Box, snapshot: IosSetupSnapshot) {
    iosNumberedStep(
        box,
        1,
        snapshot.errorMessage ?: "设备状态未满足深度扫描条件",
        listOfNotNull(snapshot.errorHint),
    )
    box.line()
    iosNumberedStep(
        box,
        2,
        "修复后重新运行",
        listOf(iosSetupCommandHint(snapshot)),
    )
}

private fun iosNumberedStep(box: Ui.Box, number: Int, title: String, details: List<String> = emptyList()) {
    box.line("$number. $title")
    details.forEach { detail -> box.wrap(detail, prefix = "   ").forEach(box::line) }
}

private fun iosScanCommandHint(options: Options): String = buildIosCommandHint("scan", options.iosHost, options.iosPort, options.iosUser, options.iosIdentity)
private fun iosScanCommandHint(snapshot: IosSetupSnapshot): String = buildIosCommandHint("scan", snapshot.host, snapshot.port, snapshot.user, snapshot.identity)
private fun iosSetupCommandHint(snapshot: IosSetupSnapshot): String = buildIosCommandHint("setup", snapshot.host, snapshot.port, snapshot.user, snapshot.identity)

private fun buildIosCommandHint(
    subcommand: String,
    host: String,
    port: Int,
    user: String,
    identity: String?,
): String = buildList {
    add("lumen ios $subcommand")
    if (host != "127.0.0.1") add("--host $host")
    if (port != 2222) add("--port $port")
    if (user != "root") add("--user $user")
    if (identity != null) add("--identity $identity")
}.joinToString(" ")
