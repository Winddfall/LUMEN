package dev.lumen.device

import dev.lumen.DeviceInfo
import dev.lumen.DeviceLine
import dev.lumen.adb.Adb

class DeviceInspector(private val adb: Adb) {
    fun select(requestedSerial: String?): DeviceLine {
        val devices = adb.devices()
        if (devices.isEmpty()) {
            throw LumenDeviceException(
                "没有检测到 Android 设备",
                "连接手机，开启 USB 调试，并在手机弹窗中允许这台 Mac。",
            )
        }
        val selected = requestedSerial
            ?.let { serial -> devices.firstOrNull { it.serial == serial } }
            ?: devices.firstOrNull { it.state == "device" }
            ?: devices.first()
        if (selected.state != "device") {
            val hint = if (selected.state == "unauthorized") {
                "在手机上勾选“始终允许这台电脑”，然后重新插拔 USB。"
            } else {
                "运行 adb devices -l 检查设备状态。"
            }
            throw LumenDeviceException("设备 ${selected.serial} 状态为 ${selected.state}", hint)
        }
        return selected
    }

    fun inspect(device: DeviceLine): DeviceInfo = DeviceInfo(
        serial = device.serial,
        state = device.state,
        manufacturer = prop(device.serial, "ro.product.manufacturer"),
        brand = prop(device.serial, "ro.product.brand"),
        model = prop(device.serial, "ro.product.model").ifBlank { device.model },
        product = device.product,
        androidRelease = prop(device.serial, "ro.build.version.release"),
        sdk = prop(device.serial, "ro.build.version.sdk"),
        fingerprint = prop(device.serial, "ro.build.fingerprint"),
        abi = prop(device.serial, "ro.product.cpu.abi"),
    )

    private fun prop(serial: String, name: String): String =
        adb.shell(serial, "getprop $name", timeoutSec = 15)
            .output
            .trim()
}

class LumenDeviceException(
    override val message: String,
    val hint: String,
) : Exception(message)
