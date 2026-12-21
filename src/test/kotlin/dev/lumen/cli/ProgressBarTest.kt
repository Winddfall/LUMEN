package dev.lumen.cli

import java.io.ByteArrayOutputStream
import java.io.PrintStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ProgressBarTest {
    @Test
    fun `repeated reconnect events print one notice per outage and never count as progress`() {
        val original = System.out
        val buffer = ByteArrayOutputStream()
        try {
            System.setOut(PrintStream(buffer, true, "UTF-8"))
            val beam = Ui.Beam(4, "扫描", live = false)
            beam.update(1)
            repeat(2) {
                beam.update(1, "reconnecting")
                beam.update(1, "reconnecting")
                beam.update(1, "reconnected")
            }
            beam.update(4)
            beam.update(4, "reconnected")
            beam.commit()
        } finally {
            System.setOut(original)
        }
        val lines = buffer.toString("UTF-8").trim().lines()
        assertEquals(4, lines.size)
        assertEquals(2, lines.count { "自动重连" in it })
        assertTrue("25%  1/4" in lines.first())
        assertTrue("100%  4/4" in lines.last())
    }

    @Test
    fun `nothing scanned shows only the head and the track`() {
        assertEquals("▌" + "░".repeat(30), Ui.plainBar(0, 30))
    }

    @Test
    fun `the head marks how far the solid part reaches`() {
        assertEquals("█".repeat(10) + "▌" + "░".repeat(20), Ui.plainBar(10, 30))
        assertEquals("█".repeat(29) + "▌" + "░", Ui.plainBar(29, 30))
    }

    @Test
    fun `a finished track ends on the head`() {
        assertEquals("█".repeat(30) + "▌", Ui.plainBar(30, 30))
    }

    @Test
    fun `every track is exactly one cell wider than the width`() {
        for (cells in 0..30) {
            assertEquals(31, Ui.plainBar(cells, 30).length, "cells=$cells")
        }
    }

    @Test
    fun `out of range values are clamped`() {
        assertEquals(Ui.plainBar(30, 30), Ui.plainBar(99, 30))
        assertEquals(Ui.plainBar(0, 30), Ui.plainBar(-5, 30))
    }

    @Test
    fun `ascii fallback uses plain characters`() {
        assertEquals("###|" + "-".repeat(5), Ui.plainBar(3, 8, unicode = false))
    }
}

class OrangeGradientTest {
    @Test
    fun `the ramp runs from ember to white gold`() {
        assertEquals(Triple(0x6e, 0x26, 0x00), Ui.gradientRgb(0.0))
        assertEquals(Triple(0xff, 0xf2, 0xc8), Ui.gradientRgb(1.0))
        val mid = Ui.gradientRgb(0.6)
        assertEquals(Triple(0xff, 0x8a, 0x1f), mid)
    }

    @Test
    fun `brightness rises along the ramp`() {
        val luma = (0..10).map { val (r, g, b) = Ui.gradientRgb(it / 10.0); r * 3 + g * 6 + b }
        assertTrue(luma.zipWithNext().all { (a, b) -> b >= a }, "luma=$luma")
    }

    @Test
    fun `a 20 cell bar has many distinct steps, not a flat colour`() {
        val codes = (0 until 20).map { Ui.gradientCode(it / 19.0, truecolor = true) }
        assertEquals(20, codes.toSet().size)
    }

    @Test
    fun `truecolor and 256 fallback emit different escape payloads`() {
        assertTrue(Ui.gradientCode(0.5, truecolor = true).startsWith("38;2;"))
        assertTrue(Ui.gradientCode(0.5, truecolor = false).startsWith("38;5;"))
    }

    @Test
    fun `out of range input is clamped`() {
        assertEquals(Ui.gradientRgb(0.0), Ui.gradientRgb(-1.0))
        assertEquals(Ui.gradientRgb(1.0), Ui.gradientRgb(2.0))
    }
}
