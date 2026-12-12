package dev.lumen.device

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class RouterTest {
    private fun android(id: String, state: String = "device") = DetectedDevice(Os.ANDROID, id, "Pixel", state)
    private fun detection(vararg d: DetectedDevice) = Detection(d.toList(), androidToolMissing = false)

    @Test
    fun `default detection only asks adb for Android devices`() {
        val detection = Router.detectAndroid(adb = null)
        assertTrue(detection.devices.isEmpty())
        assertTrue(detection.androidToolMissing)
    }

    @Test
    fun `a single ready device is chosen without asking`() {
        val choice = Router.choose(detection(android("A")), null)
        assertIs<Router.Choice.One>(choice)
        assertEquals(Os.ANDROID, choice.device.os)
    }

    @Test
    fun `two ready devices need an explicit choice`() {
        assertIs<Router.Choice.Many>(Router.choose(detection(android("A"), android("B")), null))
    }

    @Test
    fun `serial picks one device even when several are attached`() {
        val choice = Router.choose(detection(android("A"), android("B")), "B")
        assertEquals("B", assertIs<Router.Choice.One>(choice).device.id)
    }

    @Test
    fun `unauthorized device is reported as not ready, not as missing`() {
        assertIs<Router.Choice.NotReady>(Router.choose(detection(android("A", "unauthorized")), null))
    }

    @Test
    fun `nothing attached or unknown serial is none`() {
        assertIs<Router.Choice.None>(Router.choose(detection(), null))
        assertTrue(assertIs<Router.Choice.None>(Router.choose(detection(android("A")), "Z")).why!!.contains("Z"))
    }
}
