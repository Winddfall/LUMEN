package dev.lumen.cli

import java.io.ByteArrayOutputStream
import java.io.PrintStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class BoxTest {
    private fun render(width: Int, body: Ui.Box.() -> Unit): List<String> {
        val original = System.out
        val buffer = ByteArrayOutputStream()
        System.setOut(PrintStream(buffer, true, "UTF-8"))
        try {
            Ui.Box(width).body()
        } finally {
            System.setOut(original)
        }
        return buffer.toString().trimEnd().lines()
    }

    @Test
    fun `every rule and row is exactly the box width`() {
        val lines = render(60) {
            top("LUMEN")
            line()
            divider("设备")
            row("型号", "Xiaomi 23013RK75C")
            row("系统", "Android 15")
            bottom()
        }
        lines.forEach { assertEquals(60, Ui.visibleWidth(it), "line=${it}") }
    }

    @Test
    fun `rows align CJK labels`() {
        val lines = render(60) {
            row("型号", "A")
            row("LLM 候选", "B")
        }
        val values = lines.map { Ui.visibleWidth(it.substringBefore('A').substringBefore('B')) }
        assertEquals(values[0], values[1])
    }

    @Test
    fun `content is truncated, never wrapped, when it exceeds the inner width`() {
        val long = "x".repeat(200)
        val lines = render(60) { line(long) }
        assertEquals(1, lines.size)
        assertEquals(60, Ui.visibleWidth(lines.single()))
    }

    @Test
    fun `wrap splits long text into box-sized lines`() {
        val lines = render(60) { wrap("副作用：" + "很长的说明".repeat(20)).forEach(::line) }
        assertTrue(lines.size > 1)
        lines.forEach { assertTrue(Ui.visibleWidth(it) <= 60, "line=$it") }
    }
}
