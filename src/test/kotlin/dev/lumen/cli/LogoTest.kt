package dev.lumen.cli

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LogoTest {
    private val faceCell = Regex("\u001B\\[48;5;[0-9]+m \u001B\\[0m")
    private val shadowCell = Regex("\u001B\\[38;(?:2;[0-9]+;[0-9]+;[0-9]+|5;[0-9]+)m([╗║╔╚═╝])\u001B\\[0m")

    private fun visible(frame: List<String>): List<String> = frame.map { row ->
        row.replace(faceCell, "█").replace(shadowCell, "$1").drop(1).replace('█', ' ')
    }

    @Test
    fun `all rows have the same width so the word never shears`() {
        assertEquals(1, Logo.rows.map { it.length }.toSet().size)
        assertEquals(5, Logo.rows.size)
        assertEquals(40, Logo.width)
    }

    @Test
    fun `plain frame has no escape codes and matches the resting rows`() {
        val frame = Logo.frame(beam = 10, color = false)
        assertEquals(Logo.rows, frame)
        assertFalse(frame.any { '\u001B' in it })
    }

    @Test
    fun `U E and N stay as ordinary block letters`() {
        assertEquals(
            listOf(
                "██  ██  ██   ██  ██████  ██   ██",
                "██  ██  ███ ███  ██      ███  ██",
                "██  ██  ██ █ ██  █████   ██ █ ██",
                "██  ██  ██   ██  ██      ██  ███",
                " ████   ██   ██  ██████  ██   ██",
            ),
            Logo.rows.map { it.substring(8) },
        )
    }

    @Test
    fun `only L and M receive depth strokes`() {
        val frame = Logo.frame(beam = null, color = true, truecolor = true)
        val depth = visible(frame)
        assertEquals(Logo.width, depth[0].length)
        assertEquals(
            listOf(
                "  ╗               ╗    ╗",
                "  ║                ╗   ║",
                "  ║               ╔ ╗  ║",
                "  ║               ║ ╚  ║",
                "      ╗           ║    ║",
                "╚═════╝         ╚═╝  ╚═╝",
            ),
            depth.map { it.trimEnd() },
        )
    }

    @Test
    fun `M shadows every arm shoulder centre and foot`() {
        val depth = visible(Logo.frame(beam = null, color = true, truecolor = true))
        val m = depth.map { it.substring(16, 24).trimEnd() }
        assertEquals(
            listOf(
                "  ╗    ╗",
                "   ╗   ║",
                "  ╔ ╗  ║",
                "  ║ ╚  ║",
                "  ║    ║",
                "╚═╝  ╚═╝",
            ),
            m,
        )
        assertTrue(m[0].endsWith("╗") && m[1].endsWith("║"))
        assertTrue(m[2].contains("╔") && m[2].contains("╗"))
        assertTrue(m[3].contains("╚"))
        assertEquals("╚═╝  ╚═╝", m.last())
    }

    @Test
    fun `both color modes use the same shadow strokes`() {
        val rgb = Logo.frame(beam = null, color = true, truecolor = true)
        val indexed = Logo.frame(beam = null, color = true)
        assertTrue("\u001B[38;2;" in rgb.first())
        assertTrue("\u001B[38;5;" in indexed.first())
        assertEquals(visible(rgb), visible(indexed))
    }

    @Test
    fun `ghostty and kitty use the image depth overlay`() {
        listOf(
            mapOf("TERM" to "xterm-ghostty"),
            mapOf("TERM" to "xterm-kitty"),
            mapOf("TERM" to "xterm-256color", "TERM_PROGRAM" to "ghostty"),
        ).forEach { env ->
            val image = assertNotNull(Logo.sideImage(env))
            assertTrue(image.startsWith("\u001B_Ga=T,f=100,c=${Logo.width},r=6,C=1,q=2,"))
        }
        assertNull(Logo.sideImage(mapOf("TERM" to "xterm-256color")))
        assertNull(Logo.sideImage(mapOf("TERM" to "xterm-ghostty", "TMUX" to "/tmp/tmux")))
        assertNull(Logo.sideImage(mapOf("TERM" to "screen-256color")))
    }

    @Test
    fun `image overlay mode leaves ASCII depth disabled`() {
        val frame = Logo.frame(beam = null, color = true, depth = false, truecolor = true)
        assertEquals(Logo.rows.size, frame.size)
        assertFalse(frame.any { row -> shadowCell.containsMatchIn(row) })
    }

    @Test
    fun `the last sweep frame is the resting frame`() {
        val last = (-2..Logo.width + 10 step 2).last
        assertEquals(Logo.frame(null, true), Logo.frame(last, true))
    }

    @Test
    fun `the beam changes the colours but not the shape`() {
        val before = Logo.frame(beam = -2, color = true)
        val during = Logo.frame(beam = 20, color = true)
        assertTrue(before != during)
        assertEquals(
            before.map { it.replace(faceCell, " ") },
            during.map { it.replace(faceCell, " ") },
        )
    }

    @Test
    fun `ascii fallback is pure ascii`() {
        assertTrue(Logo.PLAIN.all { it.code < 128 })
    }
}
