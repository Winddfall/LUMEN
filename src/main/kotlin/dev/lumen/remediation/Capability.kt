package dev.lumen.remediation

import dev.lumen.adb.shellQuote

/**
 * A device-side switch LUMEN is allowed to flip. Every capability knows how to read its
 * current value, how to write one, and how to prove the write took effect.
 */
sealed interface Capability {
    val id: String
    val title: String
    val sideEffect: String

    /** Value LUMEN writes when restricting. */
    val restrictedValue: String

    fun readCommand(pkg: String): String
    fun writeCommand(pkg: String, value: String): String

    /** Extracts the comparable value from the raw output of [readCommand], or null if unreadable. */
    fun parse(output: String): String?
}

class AppOpCapability(
    override val id: String,
    private val op: String,
    override val title: String,
    override val sideEffect: String,
    override val restrictedValue: String = "ignore",
) : Capability {
    override fun readCommand(pkg: String) = "cmd appops get ${shellQuote(pkg)} $op"
    override fun writeCommand(pkg: String, value: String) = "cmd appops set ${shellQuote(pkg)} $op $value"

    override fun parse(output: String): String? {
        val line = output.lineSequence().map(String::trim).firstOrNull { it.startsWith("$op:") }
        if (line != null) return line.removePrefix("$op:").trim().substringBefore(';').trim().ifBlank { null }
        // No explicit entry means the app runs on the system default for this op.
        val default = output.lineSequence().map(String::trim)
            .firstOrNull { it.startsWith("Default mode:") }
            ?.removePrefix("Default mode:")?.trim()
        return default?.takeIf { it.isNotBlank() }
    }
}

object StandbyBucketCapability : Capability {
    override val id = "standby-bucket"
    override val title = "把应用放入「罕用」待机分组"
    override val sideEffect = "系统会推迟该应用的后台任务和推送，通知可能延迟；打开应用后会自动恢复。"
    override val restrictedValue = "40"

    override fun readCommand(pkg: String) = "am get-standby-bucket ${shellQuote(pkg)}"
    override fun writeCommand(pkg: String, value: String) = "am set-standby-bucket ${shellQuote(pkg)} $value"
    override fun parse(output: String): String? =
        output.lineSequence().map(String::trim).firstOrNull { it.matches(Regex("\\d+")) }
}

object Capabilities {
    val runAnyInBackground = AppOpCapability(
        id = "run-any-in-background",
        op = "RUN_ANY_IN_BACKGROUND",
        title = "禁止应用在后台持续运行",
        sideEffect = "应用退到后台后可能被系统停止，聊天、下载、音乐等后台任务会中断；前台使用不受影响。",
    )

    val all: List<Capability> = listOf(runAnyInBackground, StandbyBucketCapability)

    fun byId(id: String): Capability? = all.firstOrNull { it.id == id }
}

/** Things LUMEN will describe but never execute. */
enum class ManualAction(val title: String, val reason: String) {
    FORCE_STOP("强制停止", "会中断应用当前状态，且系统很快会重新拉起，没有可恢复的前状态。"),
    DISABLE("禁用应用", "可能破坏依赖它的功能；系统应用禁用后部分机型无法启动。"),
    UNINSTALL("卸载当前用户应用", "会删除应用数据，LUMEN 无法恢复。"),
    REVOKE_PERMISSION("撤销运行时权限", "可能让应用的主要功能失效，需要你判断。"),
    SYSTEM_COMPONENT("修改系统组件或共享 UID 组件", "会影响同一 UID 下的其他应用。"),
}
