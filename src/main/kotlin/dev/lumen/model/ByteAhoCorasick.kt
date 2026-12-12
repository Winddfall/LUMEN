package dev.lumen.model

/**
 * Flat-table byte-level Aho-Corasick DFA with ASCII case folding.
 *
 * Each byte transition is a single array lookup with zero allocations and no
 * failure-link traversal at scan time. Patterns carry a bitmask [tag] so one
 * pass over raw bytes simultaneously detects UTF-8, UTF-16LE, and UTF-16BE
 * candidates.
 */
internal class ByteAhoCorasick private constructor(
    private val next: IntArray,
    private val outMask: IntArray,
) {
    fun step(state: Int, byte: Int): Int =
        next[(state shl 8) or LOWER_TABLE[byte and 0xFF]]

    fun outputMask(state: Int): Int = outMask[state]

    class Builder {
        private val transitions = ArrayList<IntArray>(1024)
        private val masks = ArrayList<Int>(1024)

        init {
            newNode()
        }

        private fun newNode(): Int {
            val id = transitions.size
            transitions.add(IntArray(256) { -1 })
            masks.add(0)
            return id
        }

        fun add(pattern: ByteArray, tag: Int) {
            if (pattern.isEmpty()) return
            var node = 0
            for (raw in pattern) {
                val b = LOWER_TABLE[raw.toInt() and 0xFF]
                var child = transitions[node][b]
                if (child == -1) {
                    child = newNode()
                    transitions[node][b] = child
                }
                node = child
            }
            masks[node] = masks[node] or tag
        }

        fun build(): ByteAhoCorasick {
            val count = transitions.size
            val fail = IntArray(count)
            val queue = IntArray(count)
            var head = 0
            var tail = 0

            val root = transitions[0]
            for (b in 0 until 256) {
                val child = root[b]
                if (child != -1) {
                    fail[child] = 0
                    queue[tail++] = child
                } else {
                    root[b] = 0
                }
            }

            while (head < tail) {
                val u = queue[head++]
                val uTrans = transitions[u]
                val fTrans = transitions[fail[u]]
                for (b in 0 until 256) {
                    val v = uTrans[b]
                    if (v != -1) {
                        val fv = fTrans[b]
                        fail[v] = fv
                        masks[v] = masks[v] or masks[fv]
                        queue[tail++] = v
                    } else {
                        uTrans[b] = fTrans[b]
                    }
                }
            }

            val flatNext = IntArray(count shl 8)
            val flatOut = IntArray(count)
            for (i in 0 until count) {
                System.arraycopy(transitions[i], 0, flatNext, i shl 8, 256)
                flatOut[i] = masks[i]
            }
            return ByteAhoCorasick(flatNext, flatOut)
        }
    }

    companion object {
        const val TAG_UTF8 = 1
        const val TAG_UTF16LE = 2
        const val TAG_UTF16BE = 4

        val LOWER_TABLE = IntArray(256) { i ->
            if (i in 'A'.code..'Z'.code) i + 32 else i
        }
    }
}
