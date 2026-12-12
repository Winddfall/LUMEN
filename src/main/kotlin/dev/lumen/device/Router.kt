package dev.lumen.device

import dev.lumen.adb.Adb

enum class Os(val label: String) { ANDROID("Android"), IOS("iOS / iPadOS") }

data class DetectedDevice(
    val os: Os,
    val id: String,
    val name: String,
    val state: String,
    val detail: String = "",
) {
    val ready: Boolean get() = state == "device" || state == "usb"
}

data class Detection(
    val devices: List<DetectedDevice>,
    val androidToolMissing: Boolean,
)

/** Detects the Android phones exposed by adb. */
object Router {
    fun detectAndroid(adb: Adb?): Detection {
        val android = adb?.devices().orEmpty().map { line ->
            DetectedDevice(
                os = Os.ANDROID,
                id = line.serial,
                name = line.model.ifBlank { line.product }.ifBlank { "Android 设备" },
                state = line.state,
            )
        }
        return Detection(android, androidToolMissing = adb == null)
    }

    /** Picks the device a bare `lumen scan` should use, or explains why it cannot. */
    fun choose(detection: Detection, serial: String?): Choice {
        val usable = detection.devices
        if (serial != null) {
            usable.firstOrNull { it.id == serial }?.let { return Choice.One(it) }
            return Choice.None("找不到序列号为 $serial 的设备")
        }
        val ready = usable.filter { it.ready }
        return when {
            ready.size == 1 -> Choice.One(ready.single())
            ready.size > 1 -> Choice.Many(ready)
            usable.isNotEmpty() -> Choice.NotReady(usable.first())
            else -> Choice.None(null)
        }
    }

    sealed interface Choice {
        data class One(val device: DetectedDevice) : Choice
        data class Many(val devices: List<DetectedDevice>) : Choice
        data class NotReady(val device: DetectedDevice) : Choice
        data class None(val why: String?) : Choice
    }
}
