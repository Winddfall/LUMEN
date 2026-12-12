package dev.lumen.cli

import java.util.Base64

/**
 * The LUMEN wordmark: solid block letters that a beam of light sweeps across on start-up.
 * Colour is a per-column gradient (ember to white-gold), so the word looks lit from one side.
 * Without a colour terminal it falls back to plain ASCII and never animates.
 */
internal object Logo {
    // Five rows of full blocks with a two-column gap between letters.
    private val glyphs: Map<Char, List<String>> = mapOf(
        'L' to listOf(
            "██    ",
            "██    ",
            "██    ",
            "██    ",
            "██████",
        ),
        'U' to listOf(
            "██  ██",
            "██  ██",
            "██  ██",
            "██  ██",
            " ████ ",
        ),
        'M' to listOf(
            "██   ██",
            "███ ███",
            "██ █ ██",
            "██   ██",
            "██   ██",
        ),
        'E' to listOf(
            "██████",
            "██    ",
            "█████ ",
            "██    ",
            "██████",
        ),
        'N' to listOf(
            "██   ██",
            "███  ██",
            "██ █ ██",
            "██  ███",
            "██   ██",
        ),
    )

    private const val WORD = "LUMEN"
    private const val GAP = 2

    val rows: List<String> = (0 until 5).map { r ->
        WORD.map { glyphs.getValue(it)[r] }.joinToString(" ".repeat(GAP))
    }
    val width: Int = rows.maxOf { it.length }

    // M keeps the same five-row face as the rest of the word, but every visible edge of
    // its left arm, rising shoulders, centre stroke and right arm casts its own shadow.
    // L keeps the original single outer edge; U, E and N deliberately have no shadow.
    private val mShadow = listOf(
        "  ╗    ╗",
        "  ╔╗   ║",
        "  ╔ ╗  ║",
        "  ║ ╚  ║",
        "  ║    ║",
    )
    private val lShadow = listOf(
        "  ╗",
        "  ║",
        "  ║",
        "  ║",
        "      ╗",
    )

    private val letterStarts: Map<Char, Int> = buildMap {
        var start = 0
        for (letter in WORD) {
            put(letter, start)
            start += glyphs.getValue(letter).first().length + GAP
        }
    }

    private val sideStrokes: List<Map<Int, Char>> = rows.indices.map { row ->
        buildMap {
            fun add(letter: Char, pattern: String) {
                val start = letterStarts.getValue(letter)
                pattern.forEachIndexed { column, stroke ->
                    if (stroke != ' ') put(start + column, stroke)
                }
            }
            add('L', lShadow[row])
            add('M', mShadow[row])
        }
    }

    private val bottomFace = WORD.map { letter ->
        glyphs.getValue(letter).last().map { if (it == '█' && letter in "LM") letter else ' ' }.joinToString("")
    }.joinToString(" ".repeat(GAP))

    /** ember -> amber -> gold -> white-gold, as 256-colour codes. */
    private val ramp = intArrayOf(94, 130, 166, 172, 208, 214, 220, 221, 222, 229, 230)

    private fun shade(column: Int, glow: Double): Int {
        val base = column.toDouble() / (width - 1).coerceAtLeast(1)
        val level = (base * 0.55 + glow * 0.45).coerceIn(0.0, 1.0)
        return ramp[(level * (ramp.size - 1)).toInt()]
    }

    private fun faceTone(column: Int): Int = shade(column, 0.0)

    /** The static banner and the last sweep frame share the same faces and depth. */
    fun frame(
        beam: Int?,
        color: Boolean,
        depth: Boolean = true,
        truecolor: Boolean = false,
    ): List<String> {
        if (!color) return rows
        return List(rows.size + if (depth) 1 else 0) { row ->
            val face = rows.getOrNull(row)
            buildString {
                append(' ')
                for (column in 0 until width) {
                    if (face?.get(column) == '█') {
                        val glow = if (beam == null) 0.0 else glowAt(column, beam)
                        val bg = if (glow == 0.0) faceTone(column) else shade(column, glow)
                        append("\u001B[48;5;${bg}m \u001B[0m")
                    } else if (depth) {
                        append(outlineCell(row, column, truecolor))
                    } else {
                        append(' ')
                    }
                }
            }
        }
    }

    private fun outlineCell(row: Int, column: Int, truecolor: Boolean): String {
        val stroke = if (row == rows.size) {
            val above = bottomFace[column]
            val left = bottomFace.getOrElse(column - 1) { ' ' }
            when {
                above != ' ' -> if (left == above) '═' else '╚'
                left != ' ' -> '╝'
                else -> return " "
            }
        } else {
            sideStrokes[row][column] ?: return " "
        }
        val ink = if (truecolor) shadowRgb(stroke) else shadowIndexed(stroke)
        return "\u001B[38;${ink}m$stroke\u001B[0m"
    }

    /** Transparent side depth image, anchored to the text grid in Ghostty and Kitty. */
    fun sideImage(env: Map<String, String>): String? {
        val term = env["TERM"].orEmpty()
        if ("TMUX" in env || "STY" in env || term.startsWith("screen")) return null
        if (term != "xterm-kitty" && term != "xterm-ghostty" &&
            env["TERM_PROGRAM"] != "ghostty") return null

        val png = javaClass.getResourceAsStream("wordmark-depth.png")
            ?.use { it.readBytes() } ?: return null

        val chunks = Base64.getEncoder().encodeToString(png).chunked(4096)
        return buildString {
            chunks.forEachIndexed { index, chunk ->
                append("\u001B_G")
                if (index == 0) {
                    append("a=T,f=100,c=$width,r=${rows.size + 1},C=1,q=2,")
                }
                append(if (index < chunks.lastIndex) "m=1;" else "m=0;")
                append(chunk).append("\u001B\\")
            }
        }
    }

    /** The shadow strokes keep the approved warm brown palette, with a brighter top bevel. */
    private fun shadowIndexed(glyph: Char): String = when (glyph) {
        '═', '║' -> "5;130"
        '╗', '╚', '╝', '╔' -> "5;94"
        else -> "5;130"
    }

    private fun shadowRgb(glyph: Char): String = when (glyph) {
        '═', '║' -> "2;160;89;47"
        '╗', '╚', '╝', '╔' -> "2;139;97;45"
        else -> "2;160;89;47"
    }

    private fun glowAt(column: Int, beam: Int): Double {
        val d = (column - beam).toDouble()
        // a bright head with a short tail behind it
        return when {
            d in -1.0..1.0 -> 1.0
            d < -1.0 && d > -9.0 -> (1.0 - (-d - 1.0) / 8.0) * 0.8
            else -> 0.0
        }
    }

    /** The thin line under the word: a visible-light spectrum, left to right. */
    fun spectrum(color: Boolean, glyphs: Boolean, lowerHalf: Boolean): String {
        val bar = when {
            !glyphs -> "="
            lowerHalf -> "▄"
            else -> "▀"
        }
        if (!color) return bar.repeat(width)
        val stops = intArrayOf(54, 55, 61, 67, 73, 79, 114, 150, 186, 222, 216, 210, 203, 196)
        return buildString {
            for (i in 0 until width) {
                append("\u001B[38;5;${stops[i * stops.size / width]}m").append(bar)
            }
            append("\u001B[0m")
        }
    }

    const val TAGLINE = "端侧大模型审计"
    const val PLAIN = """
 _     _   _ __  __ _____ _   _
| |   | | | |  \/  | ____| \ | |
| |   | | | | |\/| |  _| |  \| |
| |___| |_| | |  | | |___| |\  |
|_____|\___/|_|  |_|_____|_| \_|"""
}
