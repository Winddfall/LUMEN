package dev.lumen.remediation

import dev.lumen.AppScan
import dev.lumen.CapabilityStage
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel

data class PlannedAction(
    val packageName: String,
    val capabilityId: String,
    val restrictedValue: String,
    val reason: String,
    val sideEffect: String,
    val displayName: String? = null,
) {
    val label: String get() = displayName?.takeIf { it.isNotBlank() } ?: packageName
}

data class ManualItem(
    val packageName: String,
    val action: ManualAction,
    val why: String,
    val displayName: String? = null,
) {
    val label: String get() = displayName?.takeIf { it.isNotBlank() } ?: packageName
}

data class RemediationPlan(
    val createdAt: String,
    val deviceSerial: String,
    val deviceModel: String,
    val actions: List<PlannedAction>,
    val manual: List<ManualItem>,
    val skipped: List<String> = emptyList(),
)

/**
 * Turns scan results into a plan. Planning never talks to the device; it only decides
 * which apps may receive reversible background limits and which need a human.
 */
object Planner {
    fun build(
        apps: List<AppScan>,
        risks: List<RiskFinding>,
        deviceSerial: String,
        deviceModel: String,
        createdAt: String,
        explicitPackages: Set<String> = emptySet(),
    ): RemediationPlan {
        val riskByPackage = risks.associateBy { it.packageName }
        val actions = mutableListOf<PlannedAction>()
        val manual = mutableListOf<ManualItem>()
        val skipped = mutableListOf<String>()

        for (app in apps.sortedBy { it.packageName }) {
            val finding = riskByPackage[app.packageName]
            val explicit = app.packageName in explicitPackages
            val worthLimiting = explicit || isWorthLimiting(app, finding)
            if (!worthLimiting) continue

            if (app.isSystem) {
                manual += ManualItem(app.packageName, ManualAction.DISABLE, "系统内置应用，自动跳过以防影响系统功能。", app.displayName)
                skipped += "${app.displayName?.takeIf { it.isNotBlank() } ?: app.packageName}（系统应用）"
                continue
            }
            if (app.sharedUser != null) {
                manual += ManualItem(app.packageName, ManualAction.SYSTEM_COMPONENT, "与系统组件共享权限，自动跳过以保安全。", app.displayName)
                skipped += "${app.displayName?.takeIf { it.isNotBlank() } ?: app.packageName}（系统关联组件）"
                continue
            }

            val reason = finding?.title ?: "用户指定"
            Capabilities.all.forEach { capability ->
                actions += PlannedAction(
                    packageName = app.packageName,
                    capabilityId = capability.id,
                    restrictedValue = capability.restrictedValue,
                    reason = reason,
                    sideEffect = capability.sideEffect,
                    displayName = app.displayName,
                )
            }
        }
        return RemediationPlan(createdAt, deviceSerial, deviceModel, actions, manual, skipped)
    }

    /** Only apps with LLM-level evidence or an explicit review finding and a real background footprint. */
    private fun isWorthLimiting(app: AppScan, finding: RiskFinding?): Boolean {
        if (finding == null) return false
        val llm = app.verdict?.isLlm == true && app.verdict.stage.rank >= CapabilityStage.CODE_PRESENT.rank
        val review = finding.level == RiskLevel.REVIEW
        val background = app.backgroundCapabilities.isNotEmpty()
        return (llm || review) && background
    }
}
