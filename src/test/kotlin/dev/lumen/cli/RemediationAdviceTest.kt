package dev.lumen.cli

import dev.lumen.remediation.ActionRecord
import dev.lumen.remediation.Outcome
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RemediationAdviceTest {
    private fun record(pkg: String, cap: String, outcome: Outcome) = ActionRecord(
        packageName = pkg,
        capabilityId = cap,
        original = "allow",
        target = "ignore",
        after = null,
        outcome = outcome,
        command = "",
        exitCode = 1,
        output = "",
    )

    @Test
    fun `gives specific plain-chinese advice for standby bucket not verified`() {
        val advice = remediationAdvice(
            failed = listOf(record("cn.edu.buaa.ibuaa", "standby-bucket", Outcome.NOT_VERIFIED)),
            labelsByPkg = mapOf("cn.edu.buaa.ibuaa" to "i北航"),
            dirPath = "lumen-out",
        )
        assertEquals(1, advice.size)
        assertTrue(advice.single().contains("「i北航」"))
        assertTrue(advice.single().contains("低活跃待机"))
        assertTrue(advice.single().contains("后台划掉"))
    }

    @Test
    fun `groups multiple denied apps into one rom security advice`() {
        val advice = remediationAdvice(
            failed = listOf(
                record("com.a", "run-any-in-background", Outcome.DENIED),
                record("com.b", "standby-bucket", Outcome.DENIED),
            ),
            labelsByPkg = mapOf("com.a" to "应用A", "com.b" to "应用B"),
            dirPath = "lumen-out",
        )
        assertEquals(1, advice.size)
        assertTrue(advice.single().contains("「应用A」、「应用B」"))
        assertTrue(advice.single().contains("USB 调试（安全设置）"))
    }

    @Test
    fun `gives rollback advice when rollback fails`() {
        val advice = remediationAdvice(
            failed = listOf(record("com.a", "run-any-in-background", Outcome.ROLLBACK_FAILED)),
            labelsByPkg = emptyMap(),
            dirPath = "lumen-out",
        )
        assertEquals(1, advice.size)
        assertTrue(advice.single().contains("lumen rollback lumen-out"))
    }
}
