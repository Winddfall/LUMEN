package dev.lumen.remediation

import dev.lumen.adb.Adb

enum class Outcome(val label: String) {
    APPLIED("已应用"),
    ALREADY("原本就是该值"),
    UNSUPPORTED("设备不支持"),
    DENIED("被系统拒绝"),
    UNREADABLE("无法读取原值"),
    NOT_VERIFIED("写入后复查不一致"),
    TIMEOUT("超时"),
    ROLLED_BACK("已回滚"),
    ROLLBACK_FAILED("回滚失败"),
}

data class ActionRecord(
    val packageName: String,
    val capabilityId: String,
    val original: String?,
    val target: String,
    val after: String?,
    val outcome: Outcome,
    val command: String,
    val exitCode: Int,
    val output: String,
) {
    /** A rollback entry exists only when the device really changed and we know the exact old value. */
    val reversible: Boolean get() = outcome == Outcome.APPLIED && original != null
}

data class ExecutionReport(val records: List<ActionRecord>) {
    val applied: List<ActionRecord> get() = records.filter { it.reversible }
}

class Executor(private val adb: Adb, private val serial: String) {
    fun probe(capability: Capability, samplePackage: String): Boolean {
        val result = adb.shell(serial, capability.readCommand(samplePackage), timeoutSec = 20)
        return result.ok && !result.output.contains("Unknown operation") && capability.parse(result.output) != null
    }

    fun apply(plan: RemediationPlan, onStep: (ActionRecord) -> Unit = {}): ExecutionReport {
        val records = plan.actions.map { action ->
            applyOne(action).also(onStep)
        }
        return ExecutionReport(records)
    }

    fun applyOne(action: PlannedAction): ActionRecord {
        val capability = Capabilities.byId(action.capabilityId)
            ?: return failed(action, Outcome.UNSUPPORTED, null, "未知能力 ${action.capabilityId}")

        val read = adb.shell(serial, capability.readCommand(action.packageName), timeoutSec = 20)
        if (read.timedOut) return failed(action, Outcome.TIMEOUT, null, read.output)
        val original = if (read.ok) capability.parse(read.output) else null
        if (original == null) return failed(action, Outcome.UNREADABLE, null, read.output)

        if (original.equals(action.restrictedValue, ignoreCase = true)) {
            return ActionRecord(action.packageName, action.capabilityId, original, action.restrictedValue, original, Outcome.ALREADY, "", 0, "")
        }

        val command = capability.writeCommand(action.packageName, action.restrictedValue)
        val write = adb.shell(serial, command, timeoutSec = 20)
        if (write.timedOut) return failed(action, Outcome.TIMEOUT, original, write.output, command)
        if (!write.ok || looksRejected(write.output)) {
            return ActionRecord(action.packageName, action.capabilityId, original, action.restrictedValue, null, classify(write.output), command, write.code, write.output.trim())
        }

        val after = adb.shell(serial, capability.readCommand(action.packageName), timeoutSec = 20)
            .takeIf { it.ok }?.let { capability.parse(it.output) }
        val verified = after != null && after.equals(action.restrictedValue, ignoreCase = true)
        return ActionRecord(
            packageName = action.packageName,
            capabilityId = action.capabilityId,
            original = original,
            target = action.restrictedValue,
            after = after,
            outcome = if (verified) Outcome.APPLIED else Outcome.NOT_VERIFIED,
            command = command,
            exitCode = write.code,
            output = write.output.trim(),
        )
    }

    fun rollback(entries: List<RollbackEntry>, onStep: (ActionRecord) -> Unit = {}): ExecutionReport {
        val records = entries.map { entry ->
            val capability = Capabilities.byId(entry.capabilityId)
            if (capability == null) {
                return@map ActionRecord(entry.packageName, entry.capabilityId, entry.original, entry.original, null, Outcome.UNSUPPORTED, "", -1, "未知能力").also(onStep)
            }
            val command = capability.writeCommand(entry.packageName, entry.original)
            val write = adb.shell(serial, command, timeoutSec = 20)
            val after = adb.shell(serial, capability.readCommand(entry.packageName), timeoutSec = 20)
                .takeIf { it.ok }?.let { capability.parse(it.output) }
            val ok = write.ok && !looksRejected(write.output) && after.equals(entry.original, ignoreCase = true)
            ActionRecord(
                packageName = entry.packageName,
                capabilityId = entry.capabilityId,
                original = entry.original,
                target = entry.original,
                after = after,
                outcome = if (ok) Outcome.ROLLED_BACK else Outcome.ROLLBACK_FAILED,
                command = command,
                exitCode = write.code,
                output = write.output.trim(),
            ).also(onStep)
        }
        return ExecutionReport(records)
    }

    private fun failed(action: PlannedAction, outcome: Outcome, original: String?, output: String, command: String = ""): ActionRecord =
        ActionRecord(action.packageName, action.capabilityId, original, action.restrictedValue, null, outcome, command, -1, output.trim())

    private fun looksRejected(output: String): Boolean {
        val text = output.lowercase()
        return "exception" in text || "error:" in text || "not allowed" in text || "permission denial" in text
    }

    private fun classify(output: String): Outcome {
        val text = output.lowercase()
        return when {
            "securityexception" in text || "permission denial" in text || "not allowed" in text -> Outcome.DENIED
            "unknown operation" in text || "unknown command" in text || "no such" in text -> Outcome.UNSUPPORTED
            else -> Outcome.DENIED
        }
    }
}
