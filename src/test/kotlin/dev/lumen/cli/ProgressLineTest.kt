package dev.lumen.cli

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ProgressLineTest {
    private val bar = "░░▒▒▓▓██▶" + "·".repeat(12)

    @Test
    fun `a wide terminal keeps the whole tail`() {
        val line = Ui.progressLine("扫描", bar, 50, 219, 437, "剩 ~12s", 120)
        assertTrue(line.contains("剩 ~12s"))
        assertTrue(Ui.visibleWidth(line) < 120)
    }

    @Test
    fun `a narrow terminal drops the tail but keeps the numbers`() {
        val line = Ui.progressLine("扫描", bar, 50, 219, 437, "剩 ~12s", 40)
        assertTrue(Ui.visibleWidth(line) <= 39, "width=${Ui.visibleWidth(line)}")
        assertTrue(line.contains("50%"))
        assertTrue(line.contains("219/437"))
    }

    @Test
    fun `CJK counts as two columns`() {
        assertEquals(3, Ui.visibleWidth("剩~"))
        assertEquals(2, Ui.visibleWidth("ab"))
    }

    @Test
    fun `colour escapes are not counted as visible width`() {
        assertEquals(2, Ui.visibleWidth("\u001B[38;5;208m██\u001B[0m"))
        assertEquals(31, Ui.visibleWidth("\u001B[38;5;208m" + "█".repeat(30) + "\u001B[0m▌"))
    }

    @Test
    fun `truncation keeps escape sequences intact and closes colour`() {
        val text = "\u001B[38;5;208m" + "█".repeat(10) + "\u001B[0m"
        val cut = Ui.truncateAnsi(text, 4)
        assertEquals(4, Ui.visibleWidth(cut))
        assertTrue(cut.endsWith("\u001B[0m"))
    }

    @Test
    fun `padding fills to the requested width`() {
        assertEquals(10, Ui.visibleWidth(Ui.padAnsi("abc", 10)))
        assertEquals(10, Ui.visibleWidth(Ui.padAnsi("剩", 10)))
    }
}
