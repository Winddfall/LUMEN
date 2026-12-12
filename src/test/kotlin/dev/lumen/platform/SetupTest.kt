package dev.lumen.platform

import dev.lumen.DeviceLine
import dev.lumen.cli.SetupDeviceState
import dev.lumen.cli.Ui
import dev.lumen.cli.setupDeviceIndicator
import dev.lumen.cli.setupDeviceState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SetupTest {
    @Test
    fun `platform tools url matches the host os`() {
        val url = Setup.platformToolsUrl()
        assertTrue(url.startsWith("https://dl.google.com/android/repository/platform-tools-latest-"))
        val expected = when {
            Platform.isWindows -> "windows"
            Platform.isMac -> "darwin"
            else -> "linux"
        }
        assertTrue(url.endsWith("$expected.zip"))
    }

    @Test
    fun `setup only inspects adb`() {
        val tool = Setup.inspectAdb()
        assertEquals("adb", tool.name)
        assertTrue(tool.state == ToolState.READY || tool.state == ToolState.MISSING)
    }

    @Test
    fun `setup distinguishes connected device states`() {
        assertEquals(SetupDeviceState.CONNECT, setupDeviceState(emptyList()))
        assertEquals(
            SetupDeviceState.AUTHORIZE,
            setupDeviceState(listOf(DeviceLine("A", "unauthorized"))),
        )
        assertEquals(
            SetupDeviceState.OFFLINE,
            setupDeviceState(listOf(DeviceLine("A", "offline"))),
        )
        assertEquals(
            SetupDeviceState.READY,
            setupDeviceState(listOf(DeviceLine("A", "device"))),
        )
    }

    @Test
    fun `ready setup connection uses success indicator`() {
        assertEquals(Ui.ok, setupDeviceIndicator(SetupDeviceState.READY))
        assertEquals(Ui.warn, setupDeviceIndicator(SetupDeviceState.AUTHORIZE))
        assertEquals(Ui.warn, setupDeviceIndicator(SetupDeviceState.OFFLINE))
        assertEquals(Ui.bad, setupDeviceIndicator(SetupDeviceState.CONNECT))
    }
}
