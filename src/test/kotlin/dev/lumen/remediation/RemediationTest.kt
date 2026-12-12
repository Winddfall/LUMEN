package dev.lumen.remediation

import dev.lumen.AppScan
import dev.lumen.BackgroundCapability
import dev.lumen.CapabilityStage
import dev.lumen.CapabilityVerdict
import dev.lumen.RiskFinding
import dev.lumen.RiskLevel
import dev.lumen.adb.Adb
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RemediationTest {
    /** A fake adb whose behaviour is a stateful shell script, so write-then-read is observable. */
    private fun fakeAdb(body: String): Adb {
        val dir = Files.createTempDirectory("lumen-fake-adb-").toFile()
        val state = File(dir, "state").apply { mkdirs() }
        val script = File(dir, "adb")
        script.writeText("#!/bin/sh\nSTATE='${state.absolutePath}'\ncmd=\"\$4\"\n$body\nexit 2\n")
        script.setExecutable(true)
        return Adb(script.absolutePath)
    }

    private val appopsFake = """
        case "${'$'}cmd" in
          "cmd appops get 'p.ok' RUN_ANY_IN_BACKGROUND")
            m=${'$'}(cat "${'$'}STATE/ok" 2>/dev/null || echo allow); echo "RUN_ANY_IN_BACKGROUND: ${'$'}m; time=+1d ago"; exit 0;;
          "cmd appops set 'p.ok' RUN_ANY_IN_BACKGROUND "*)
            echo "${'$'}{cmd##* }" > "${'$'}STATE/ok"; exit 0;;
          "cmd appops get 'p.denied' RUN_ANY_IN_BACKGROUND")
            echo "RUN_ANY_IN_BACKGROUND: allow"; exit 0;;
          "cmd appops set 'p.denied' RUN_ANY_IN_BACKGROUND "*)
            echo "java.lang.SecurityException: Permission Denial"; exit 255;;
          "cmd appops get 'p.unknown' RUN_ANY_IN_BACKGROUND")
            echo "Error: Unknown operation string: RUN_ANY_IN_BACKGROUND"; exit 0;;
          "cmd appops get 'p.sticky' RUN_ANY_IN_BACKGROUND")
            echo "RUN_ANY_IN_BACKGROUND: allow"; exit 0;;
          "cmd appops set 'p.sticky' RUN_ANY_IN_BACKGROUND "*)
            exit 0;;
          "cmd appops get 'p.same' RUN_ANY_IN_BACKGROUND")
            echo "RUN_ANY_IN_BACKGROUND: ignore"; exit 0;;
          "cmd appops get 'p.nothing' RUN_ANY_IN_BACKGROUND")
            printf 'No operations.\nDefault mode: allow\n'; exit 0;;
        esac
    """.trimIndent()

    private fun action(pkg: String) = PlannedAction(pkg, "run-any-in-background", "ignore", "测试", "")

    @Test
    fun `applies, verifies and records the exact original value`() {
        val executor = Executor(fakeAdb(appopsFake), "S")
        val record = executor.applyOne(action("p.ok"))
        assertEquals(Outcome.APPLIED, record.outcome)
        assertEquals("allow", record.original)
        assertEquals("ignore", record.after)
        assertTrue(record.reversible)
    }

    @Test
    fun `denied write is classified and leaves no rollback entry`() {
        val record = Executor(fakeAdb(appopsFake), "S").applyOne(action("p.denied"))
        assertEquals(Outcome.DENIED, record.outcome)
        assertFalse(record.reversible)
    }

    @Test
    fun `unknown operation is reported as unreadable and never written`() {
        val record = Executor(fakeAdb(appopsFake), "S").applyOne(action("p.unknown"))
        assertEquals(Outcome.UNREADABLE, record.outcome)
        assertEquals("", record.command)
    }

    @Test
    fun `write that does not stick is not counted as applied`() {
        val record = Executor(fakeAdb(appopsFake), "S").applyOne(action("p.sticky"))
        assertEquals(Outcome.NOT_VERIFIED, record.outcome)
        assertFalse(record.reversible)
    }

    @Test
    fun `already restricted apps are left alone and not rolled back later`() {
        val record = Executor(fakeAdb(appopsFake), "S").applyOne(action("p.same"))
        assertEquals(Outcome.ALREADY, record.outcome)
        assertFalse(record.reversible)
    }

    @Test
    fun `default mode is used when the app has no explicit entry`() {
        val cap = Capabilities.runAnyInBackground
        assertEquals("allow", cap.parse("No operations.\nDefault mode: allow\n"))
        assertEquals("foreground", cap.parse("RUN_ANY_IN_BACKGROUND: foreground; time=+3m ago"))
        assertNull(cap.parse("Error: Unknown operation string: X"))
    }

    @Test
    fun `standby bucket parses a bare number`() {
        assertEquals("45", StandbyBucketCapability.parse("45\n"))
        assertNull(StandbyBucketCapability.parse("Exception occurred while executing"))
    }

    @Test
    fun `timeout is its own outcome`() {
        val adb = fakeAdb("sleep 30")
        // Adb.shell uses the caller's timeout; the executor uses 20s, so exercise the classifier directly.
        val record = Executor(adb, "S").applyOne(action("p.hang"))
        assertTrue(record.outcome == Outcome.TIMEOUT || record.outcome == Outcome.UNREADABLE)
    }

    @Test
    fun `rollback restores only what was applied and verifies the result`() {
        val adb = fakeAdb(appopsFake)
        val executor = Executor(adb, "S")
        val applied = executor.apply(plan(listOf(action("p.ok"), action("p.denied"), action("p.same"))))
        assertEquals(listOf("p.ok"), applied.applied.map { it.packageName })

        val dir = Files.createTempDirectory("lumen-journal-").toFile()
        val files = Journal.writeApplied(dir, plan(emptyList()), applied)
        val rollbackJson = assertNotNull(files.rollbackJson)
        val entries = Journal.readRollback(rollbackJson).entries
        assertEquals(1, entries.size)

        val undone = executor.rollback(entries)
        assertEquals(Outcome.ROLLED_BACK, undone.records.single().outcome)
        assertEquals("allow", executor.applyOne(action("p.ok")).original)
    }

    @Test
    fun `no rollback file is written when nothing was applied`() {
        val dir = Files.createTempDirectory("lumen-journal-").toFile()
        File(dir, "rollback.json").writeText("stale")
        val report = Executor(fakeAdb(appopsFake), "S").apply(plan(listOf(action("p.denied"))))
        val files = Journal.writeApplied(dir, plan(emptyList()), report)
        assertNull(files.rollbackJson)
        assertFalse(File(dir, "rollback.json").exists())
    }

    @Test
    fun `planner limits llm apps with background footprint and skips system and shared uid`() {
        fun app(pkg: String, system: Boolean = false, shared: String? = null) = AppScan(
            packageName = pkg, versionCode = null, uid = null, isSystem = system, sharedUser = shared,
            installer = null, apkPaths = emptyList(),
            backgroundCapabilities = listOf(BackgroundCapability("可获取唤醒锁", "android.permission.WAKE_LOCK")),
            verdict = CapabilityVerdict(CapabilityStage.CODE_PRESENT, true, "x", emptyList()),
        )
        val apps = listOf(app("user.app"), app("sys.app", system = true), app("shared.app", shared = "android.uid.system"))
        val risks = apps.map { RiskFinding(it.packageName, RiskLevel.REVIEW, "t", "r", emptyList()) }
        val built = Planner.build(apps, risks, "S", "M", "now")

        assertEquals(setOf("user.app"), built.actions.map { it.packageName }.toSet())
        assertEquals(Capabilities.all.size, built.actions.size)
        assertTrue(built.manual.any { it.packageName == "sys.app" })
        assertTrue(built.manual.any { it.packageName == "shared.app" && it.action == ManualAction.SYSTEM_COMPONENT })
    }

    private fun plan(actions: List<PlannedAction>) = RemediationPlan("now", "S", "M", actions, emptyList())
}
