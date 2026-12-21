package dev.lumen.cli

import dev.lumen.CapabilityStage
import kotlin.math.roundToInt

/**
 * LUMEN's terminal look. The motif is light: a beam that sweeps while work is running,
 * and an evidence ladder (not a risk score) that shows how far an app's LLM capability
 * is proven. Colour and unicode degrade to plain text when stdout is not a terminal.
 */
object Ui {
    private val tty: Boolean = System.console() != null && System.getenv("NO_COLOR") == null && System.getenv("TERM") != "dumb"
    private val unicode: Boolean = tty && (System.getenv("LANG").orEmpty() + System.getenv("LC_ALL").orEmpty()).contains("UTF", ignoreCase = true)

    /** 24-bit colour when the terminal says it supports it; the 256-colour cube otherwise. */
    private val truecolor: Boolean =
        System.getenv("COLORTERM")?.contains("truecolor", true) == true ||
            System.getenv("TERM")?.contains("direct", true) == true

    private val color get() = tty
    private val glyphs get() = unicode
    private val bannerGlyphs get() = color && (unicode || System.getenv("TERM_PROGRAM") == "Apple_Terminal")

    /** Keep the existing override for logo decoration. */
    private val logoDepth: Boolean = System.getenv("LUMEN_GOLD_EDGES") != "0"

    private fun sgr(code: String, text: String) = if (color) "\u001B[${code}m$text\u001B[0m" else text
    fun dim(text: String) = sgr("2", text)
    fun bold(text: String) = sgr("1", text)
    fun amber(text: String) = sgr("38;5;214", text)
    fun gold(text: String) = sgr("38;5;220", text)
    fun teal(text: String) = sgr("38;5;80", text)
    fun red(text: String) = sgr("38;5;203", text)
    fun green(text: String) = sgr("38;5;114", text)

    val ok get() = green(if (glyphs) "✓" else "ok")
    val warn get() = amber("!")
    val bad get() = red(if (glyphs) "✗" else "x")
    private val dot get() = if (glyphs) "·" else "-"

    /** Animation is for a person at a terminal: off when piped or with LUMEN_NO_ANIM=1. */
    private val animate get() = bannerGlyphs && System.getenv("LUMEN_NO_ANIM") == null
    private const val FRAME_MS = 32L
    private var shown = false

    fun banner(version: String, subtitle: String? = null) {
        if (shown) return
        shown = true
        println()
        if (bannerGlyphs) richBanner(version, subtitle) else plainBanner(version, subtitle)
    }

    private fun plainBanner(version: String, subtitle: String?) {
        Logo.PLAIN.lines().filter { it.isNotBlank() }.forEach { println("  $it") }
        println("  ${"-".repeat(Logo.width)}")
        println("  LUMEN $version  ${subtitle ?: "端侧模型审计"}")
        println()
    }

    private fun richBanner(version: String, subtitle: String?) {
        // Each logo line is one leading space plus Logo.width + 1 cells. If the window is narrower the
        // lines wrap, the cursor-up lands on the wrong row and the banner smears over older output.
        if (terminalColumns() < Logo.width + 2) return plainBanner(version, subtitle)
        val sideImage = Logo.sideImage(System.getenv())
        val spectrum = "  " + Logo.spectrum(color = true, glyphs = true, lowerHalf = sideImage == null)
        val sides = if (logoDepth) sideImage else null
        val lowerRow = if (sides == null) emptyList() else listOf(" ".repeat(Logo.width + 1))
        fun frame(beam: Int?) =
            Logo.frame(beam, color = true, depth = logoDepth && sides == null, truecolor = truecolor) + lowerRow
        val resting = frame(null)
        val height = resting.size + 1 // Includes the spectrum line.
        val animated = animate
        fun draw(frame: List<String>) {
            frame.forEach { print("\r $it\u001B[K\n") }
            print("\r$spectrum\u001B[K\n")
        }
        fun placeSides() {
            if (sides == null) return
            // The rows already exist. Anchor the transparent image once and repaint the letter faces.
            print("\r\u001B[${height}A\u001B[2C$sides\u001B[${height}B\r")
        }
        // Auto-wrap off while drawing: a terminal one column too narrow would wrap a line and break the
        // cursor-up arithmetic mid-animation.
        print("\u001B[?7l")
        try {
            if (animated) {
                print("\u001B[?25l")
                try {
                    var first = true
                    // The beam ends past the tail length, so the last sweep frame equals the resting frame.
                    for (beam in -2..Logo.width + 10 step 2) {
                        if (!first) print("\u001B[${height}A")
                        draw(frame(beam))
                        if (first) placeSides()
                        first = false
                        System.out.flush()
                        Thread.sleep(FRAME_MS)
                    }
                } finally {
                    print("\u001B[?25h")
                }
            } else {
                draw(resting)
                placeSides()
            }
        } finally {
            print("\u001B[?7h")
        }
        println("  " + dim(version) + "  " + bold(Logo.TAGLINE) + (subtitle?.let { "  " + dim("· $it") } ?: ""))
        println()
    }

    fun section(title: String) {
        println()
        println("  " + teal(if (glyphs) "▍" else "|") + " " + bold(title))
    }

    fun row(label: String, value: String) = println("    " + dim(padCjk(label, 10)) + value)

    fun note(text: String) = println("    " + dim(text))
    fun good(text: String) = println("  $ok $text")
    fun caution(text: String) = println("  $warn $text")

    /** Pads to a display width where CJK characters count double. */
    fun padCjk(text: String, width: Int): String {
        val used = text.length + text.count { it.code > 0x2E80 }
        return text + " ".repeat((width - used).coerceAtLeast(1))
    }

    /** What went wrong, what to do, in that order, in a box that is easy to spot in a long log. */
    fun problem(title: String, steps: List<String>) {
        val width = (terminalColumns() - 2).coerceIn(40, 74)
        val inner = width - 2
        val tl = if (glyphs) "╭" else "+"
        val tr = if (glyphs) "╮" else "+"
        val bl = if (glyphs) "╰" else "+"
        val br = if (glyphs) "╯" else "+"
        val ml = if (glyphs) "├" else "+"
        val mr = if (glyphs) "┤" else "+"
        val h = if (glyphs) "─" else "-"
        val v = if (glyphs) "│" else "|"
        fun rule(left: String, right: String, label: String?) {
            val content = if (label.isNullOrBlank()) {
                h.repeat(inner)
            } else {
                "$h $label " + h.repeat((width - 5 - visibleWidth(label)).coerceAtLeast(0))
            }
            System.err.println(dim("$left$content$right"))
        }
        fun wrapErr(text: String, prefix: String = ""): List<String> {
            val avail = (inner - 2 - visibleWidth(prefix)).coerceAtLeast(8)
            val lines = mutableListOf<String>()
            val current = StringBuilder()
            var used = 0
            for (ch in text) {
                val w = if (ch.code > 0x2E80) 2 else 1
                if (used + w > avail) {
                    lines += prefix + current
                    current.clear()
                    used = 0
                }
                current.append(ch)
                used += w
            }
            if (current.isNotEmpty()) lines += prefix + current
            return lines
        }
        fun line(text: String = "") = System.err.println(dim(v) + " " + padAnsi(text, inner - 2) + " " + dim(v))

        System.err.println()
        rule(tl, tr, red("出错了"))
        wrapErr(title).forEach { line(bold(it)) }
        if (steps.isNotEmpty()) {
            rule(ml, mr, "怎么办")
            steps.forEachIndexed { i, step ->
                val prefix = if (steps.size == 1) "" else "${i + 1}. "
                val cont = " ".repeat(prefix.length)
                wrapErr(step, prefix).forEachIndexed { idx, part ->
                    line(if (idx == 0) part else cont + part.removePrefix(prefix))
                }
            }
        }
        rule(bl, br, null)
        System.err.println()
    }

    // ---- evidence ladder -------------------------------------------------

    fun ladder(stage: CapabilityStage): String {
        val steps = listOf(
            CapabilityStage.CODE_PRESENT to "代码",
            CapabilityStage.CONFIGURED to "配置",
            CapabilityStage.PROVISIONED to "下发",
            CapabilityStage.WEIGHTS_ON_DISK to "权重",
        )
        val sep = " "
        return steps.joinToString(sep) { (s, name) ->
            if (stage.rank >= s.rank) amber((if (glyphs) "●" else "*") + name)
            else dim((if (glyphs) "○" else "-") + name)
        }
    }

    // ---- progress beam ---------------------------------------------------

    /**
     * Real terminal width. COLUMNS is a shell variable and is usually not exported, so ask
     * the controlling terminal directly; fall back to a safe 80 so a line never wraps.
     */
    private fun terminalColumns(): Int {
        System.getenv("COLUMNS")?.toIntOrNull()?.takeIf { it >= 10 }?.let { return it }
        return try {
            val process = ProcessBuilder("sh", "-c", "stty size < /dev/tty").redirectErrorStream(true).start()
            val text = process.inputStream.bufferedReader().readText().trim()
            process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)
            text.split(Regex("\\s+")).getOrNull(1)?.toIntOrNull()?.takeIf { it >= 10 } ?: 80
        } catch (_: Exception) {
            80
        }
    }

    /** Display columns of [text], ignoring ANSI colour sequences and counting CJK as two. */
    fun visibleWidth(text: String): Int {
        var i = 0
        var width = 0
        while (i < text.length) {
            if (text[i] == '\u001B') {
                i++
                if (i < text.length && text[i] == '[') {
                    i++
                    while (i < text.length && (text[i].isDigit() || text[i] == ';' || text[i] == '?')) i++
                    if (i < text.length) i++
                }
                continue
            }
            val cp = text.codePointAt(i)
            width += if (cp > 0x2E80) 2 else 1
            i += Character.charCount(cp)
        }
        return width
    }

    /** Keeps the right end of [text] while it fits in [budget] columns. */
    private fun String.takeWhileFromRight(budget: Int): String {
        if (visibleWidth(this) <= budget) return this
        var out = ""
        for (ch in reversed()) {
            val next = ch + out
            if (visibleWidth(next) > budget) break
            out = next
        }
        return out
    }

    /**
     * One progress line, trimmed to [columns] so the cursor-up redraw never lands on a
     * wrapped row (a wrapped row would make the next frame overwrite the wrong line).
     */
    internal fun progressLine(
        label: String,
        bar: String,
        pct: Int,
        done: Int,
        total: Int,
        tail: String,
        columns: Int,
    ): String {
        val head = "  $label  $bar  ${"%3d".format(pct)}%  $done/$total  "
        // Too narrow even for the bar alone: keep the numbers, drop the track.
        if (visibleWidth(head) > columns - 1) return "  $label ${pct}%  $done/$total"
        val budget = (columns - 1 - visibleWidth(head)).coerceAtLeast(0)
        return head + tail.takeWhileFromRight(budget)
    }

    /** Truncates [text] to [budget] visible columns without splitting an ANSI sequence. */
    fun truncateAnsi(text: String, budget: Int): String {
        var i = 0
        var width = 0
        val out = StringBuilder()
        while (i < text.length) {
            if (text[i] == '\u001B') {
                val start = i
                i++
                if (i < text.length && text[i] == '[') {
                    i++
                    while (i < text.length && (text[i].isDigit() || text[i] == ';' || text[i] == '?')) i++
                    if (i < text.length) i++
                } else if (i < text.length) {
                    i++
                }
                out.append(text, start, i)
                continue
            }
            val cp = text.codePointAt(i)
            val w = if (cp > 0x2E80) 2 else 1
            if (width + w > budget) break
            width += w
            out.appendCodePoint(cp)
            i += Character.charCount(cp)
        }
        if (width < visibleWidth(text)) out.append("\u001B[0m")
        return out.toString()
    }

    fun padAnsi(text: String, width: Int): String {
        val shown = if (visibleWidth(text) > width) truncateAnsi(text, width) else text
        return shown + " ".repeat((width - visibleWidth(shown)).coerceAtLeast(0))
    }

    /**
     * A single-line box for reported results. Sections are separated by titled rules, the
     * same way a dashboard reads: one frame, no reflow of escaped text.
     */
    class Box(val width: Int = (terminalColumns() - 2).coerceIn(36, 78)) {
        private val inner = width - 2

        fun top(title: String? = null) = rule('╭', '╮', title)
        fun divider(title: String) = rule('├', '┤', title)
        fun bottom() = rule('╰', '╯', null)

        fun line(text: String = "") = println(dim("│") + " " + padAnsi(text, inner - 2) + " " + dim("│"))

        fun row(label: String, value: String, labelWidth: Int = 12) =
            line(dim(padCjk(label, labelWidth)) + value)

        /** Wraps plain text to the box width, keeping [prefix] on every line. */
        fun wrap(text: String, prefix: String = ""): List<String> {
            val avail = (inner - 2 - visibleWidth(prefix)).coerceAtLeast(8)
            val lines = mutableListOf<String>()
            val current = StringBuilder()
            var used = 0
            for (ch in text) {
                val w = if (ch.code > 0x2E80) 2 else 1
                if (used + w > avail) {
                    lines += prefix + current
                    current.clear()
                    used = 0
                }
                current.append(ch)
                used += w
            }
            if (current.isNotEmpty()) lines += prefix + current
            return lines
        }

        private fun rule(left: Char, right: Char, title: String?) {
            val content = if (title.isNullOrBlank()) {
                "─".repeat(width - 2)
            } else {
                "─ " + title + " " + "─".repeat((width - 5 - visibleWidth(title)).coerceAtLeast(0))
            }
            println(dim("$left$content$right"))
        }
    }

    /**
     * Orange ramp for the progress fill: ember -> flame -> white-gold.
     * Returns 0-255 RGB so a true-colour terminal gets a smooth gradient.
     */
    internal fun gradientRgb(t: Double): Triple<Int, Int, Int> {
        val k = t.coerceIn(0.0, 1.0)
        val (from, to, local) = when {
            k < 0.6 -> Triple(intArrayOf(0x6e, 0x26, 0x00), intArrayOf(0xff, 0x8a, 0x1f), k / 0.6)
            else -> Triple(intArrayOf(0xff, 0x8a, 0x1f), intArrayOf(0xff, 0xf2, 0xc8), (k - 0.6) / 0.4)
        }
        return Triple(
            (from[0] + (to[0] - from[0]) * local).roundToInt(),
            (from[1] + (to[1] - from[1]) * local).roundToInt(),
            (from[2] + (to[2] - from[2]) * local).roundToInt(),
        )
    }

    /** SGR colour code for [t], using 24-bit when the terminal advertises it. */
    internal fun gradientCode(t: Double, truecolor: Boolean): String {
        val (r, g, b) = gradientRgb(t)
        if (truecolor) return "38;2;$r;$g;$b"
        fun step(v: Int) = ((v / 51.0).roundToInt()).coerceIn(0, 5)
        return "38;5;${16 + 36 * step(r) + 6 * step(g) + step(b)}"
    }

    /**
     * A plain-text version of the progress track: solid cells, a half-block head,
     * then light shading for what is left. Used by tests and by the ASCII fallback.
     */
    internal fun plainBar(cells: Int, width: Int, unicode: Boolean = true): String {
        val filled = cells.coerceIn(0, width)
        val (solid, head, rest) = if (unicode) Triple("█", "▌", "░") else Triple("#", "|", "-")
        return solid.repeat(filled) + head + rest.repeat(width - filled)
    }

    class Beam(val total: Int, val label: String, private val live: Boolean = tty) {
        private val started = System.nanoTime()
        private var last = 0L
        private val columns = terminalColumns()
        // Package names moved out of the live line, so the track can use most of the width.
        private val width = (columns - 34).coerceIn(12, 60)
        private var printed = -1
        private val samples = ArrayDeque<Pair<Long, Int>>()
        private var lastEta: Int? = null
        private var reconnecting = false

        fun update(done: Int, phase: String = "scan") {
            if (phase == "reconnecting" || phase == "reconnected") {
                val waiting = phase == "reconnecting"
                if (waiting == reconnecting) return
                reconnecting = waiting
                samples.clear()
                lastEta = null
                last = 0L
                if (live) {
                    val status = if (waiting) "$warn 手机连接中断，正在自动重连…" else "$ok 已重连，继续扫描。"
                    draw(truncateAnsi("  $status", columns - 1))
                } else if (waiting) {
                    caution("手机连接中断，正在自动重连。连接恢复后将继续扫描。")
                }
                return
            }
            val pct = if (total == 0) 100 else done * 100 / total
            if (!live) {
                // No in-place redraw when piped: report a handful of milestones instead of every step.
                val milestone = pct / 25 * 25
                if (milestone != printed || done == total) {
                    printed = milestone
                    println("  $label  ${pct}%  $done/$total")
                }
                return
            }
            if (reconnecting && done < total) return
            val now = System.nanoTime()
            if (done != total && now - last < 180_000_000L) return
            last = now

            val cells = if (total == 0) width else (done * width / total).coerceIn(0, width)
            val pulse = ((now - started) / 380_000_000L) % 2 == 0L
            val solid = if (glyphs) "█" else "#"
            val head = if (glyphs) "▌" else "|"
            val rest = if (glyphs) "░" else "-"
            val bar = buildString {
                // Ember at the tail, white-gold at the head: a real gradient across the filled part.
                for (i in 0 until cells) {
                    val t = if (cells <= 1) 1.0 else i.toDouble() / (cells - 1)
                    append(sgr(gradientCode(t, truecolor), solid))
                }
                val headCode = if (truecolor) {
                    if (pulse) "1;38;2;255;250;235" else "1;38;2;255;244;214"
                } else {
                    if (pulse) "1;38;5;231" else "1;38;5;229"
                }
                append(sgr(headCode, head))
                val remaining = width - cells
                if (remaining > 0) append(sgr("38;5;238", rest.repeat(remaining)))
            }
            val tail = if (done == total) "完成" else etaText(now, done)
            draw(compose(pct, done, bar, tail))
        }

        private var firstFrame = true

        /**
         * Redraws the one progress line. Some terminals (including the desktop app's pane)
         * treat a bare CR as a line break, so this moves up one row and clears instead.
         */
        private fun draw(line: String) {
            if (!firstFrame) print("\u001B[1A")
            print("\u001B[2K$line\n")
            System.out.flush()
            firstFrame = false
        }

        private fun compose(pct: Int, done: Int, bar: String, tail: String): String =
            progressLine(label, bar, pct, done, total, tail, columns)

        /**
         * Remaining time from the speed over the last few seconds, not since the very start.
         * The first apps carry one-off costs (dumpsys, first APK pull) and would otherwise
         * produce wildly large estimates. Smoothed so the number does not jitter.
         */
        private fun etaText(now: Long, done: Int): String {
            samples.addLast(now to done)
            while (samples.size > 2 && now - samples.first().first > 4_000_000_000L) samples.removeFirst()
            val (baseTime, baseDone) = samples.first()
            val seconds = (now - baseTime) / 1e9
            val advanced = done - baseDone
            if (done == 0 || advanced <= 0 || seconds < 1.5) {
                return lastEta?.let { "剩 ~${it}s" } ?: ""
            }
            val raw = ((total - done) / (advanced / seconds)).toInt().coerceAtLeast(0)
            // Ease towards the new value so a single slow package does not make it jump.
            val smoothed = lastEta?.let { (it * 2 + raw) / 3 } ?: raw
            lastEta = smoothed
            return "剩 ~${smoothed}s"
        }

        /** The line is already terminated by a newline, so nothing to add between phases. */
        fun commit() = System.out.flush()

        fun finish() {
            if (live && !firstFrame) print("\u001B[1A\u001B[2K")
            System.out.flush()
        }
    }

    fun bullet(text: String) = println("    ${dim(dot)} $text")
}
