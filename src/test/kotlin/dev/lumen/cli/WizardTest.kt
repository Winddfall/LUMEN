package dev.lumen.cli

import dev.lumen.DeviceLine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WizardTest {
    @Test
    fun `waitForReadyDevice tracks transitions until phone is authorized`() {
        val timeline = ArrayDeque(
            listOf(
                emptyList(),
                listOf(DeviceLine("ABC", "unauthorized", model = "Pixel")),
                listOf(DeviceLine("ABC", "device", model = "Pixel")),
            )
        )
        val states = mutableListOf<SetupDeviceState>()
        var now = 0L

        val found = waitForReadyDevice(
            timeoutMs = 10_000L,
            pollIntervalMs = 1_000L,
            initialState = SetupDeviceState.CONNECT,
            listDevices = { timeline.removeFirstOrNull() ?: emptyList() },
            onStateChange = { states += it },
            sleep = { now += it },
            clock = { now },
        )

        assertEquals(listOf("ABC"), found.map { it.serial })
        assertEquals(listOf(SetupDeviceState.AUTHORIZE), states)
    }

    @Test
    fun `waitForReadyDevice respects serial filter`() {
        val timeline = ArrayDeque(
            listOf(
                listOf(DeviceLine("OTHER", "device")),
                listOf(DeviceLine("OTHER", "device"), DeviceLine("TARGET", "device")),
            )
        )
        var now = 0L

        val found = waitForReadyDevice(
            timeoutMs = 5_000L,
            pollIntervalMs = 1_000L,
            initialState = SetupDeviceState.CONNECT,
            listDevices = { timeline.removeFirstOrNull() ?: emptyList() },
            serial = "TARGET",
            sleep = { now += it },
            clock = { now },
        )

        assertEquals(listOf("TARGET"), found.map { it.serial })
    }

    @Test
    fun `waitForReadyDevice returns empty list on timeout`() {
        var now = 0L
        val found = waitForReadyDevice(
            timeoutMs = 3_000L,
            pollIntervalMs = 1_000L,
            initialState = SetupDeviceState.CONNECT,
            listDevices = { emptyList() },
            sleep = { now += it },
            clock = { now },
        )
        assertTrue(found.isEmpty())
    }
}
