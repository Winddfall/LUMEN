package dev.lumen.adb

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AdbParsingTest {
    @Test
    fun `device list ignores daemon errors`() {
        val output = """
            * daemon not running; starting now at tcp:5037
            ADB server didn't ACK
            adb: failed to check server version: cannot connect to daemon
        """.trimIndent()
        assertTrue(parseDeviceList(output).isEmpty())
    }

    @Test
    fun `device list keeps real device states and metadata`() {
        val output = """
            List of devices attached
            R58M123ABC	device product:dreamlte model:SM_G950F device:dreamlte transport_id:3
            emulator-5554	offline
        """.trimIndent()
        val devices = parseDeviceList(output)
        assertEquals(2, devices.size)
        assertEquals("R58M123ABC", devices.first().serial)
        assertEquals("SM_G950F", devices.first().model)
        assertEquals("emulator-5554", devices.last().serial)
    }
}
