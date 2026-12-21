package dev.lumen.model

import dev.lumen.BinaryEvidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.PushbackInputStream
import java.security.SecureRandom

/**
 * Streams only code, config, and model entries out of a large APK on the device
 * over `adb exec-out`, skipping bulky video/image/audio/font assets before they
 * ever cross the USB bus or touch host disk.
 *
 * Returns `null` if the APK is not a good candidate for selective streaming or if
 * any framing/transport check fails, allowing callers to fall back cleanly to a
 * full `adb pull`.
 */
object ApkStreamExtractor {
    const val STREAM_THRESHOLD_BYTES = 32L * 1024 * 1024
    private const val MAX_STREAM_ENTRIES = 120
    private const val MAX_MANIFEST_BYTES = 4L * 1024 * 1024
    private const val MAX_ARSC_BYTES = 64L * 1024 * 1024
    private const val HIGH_ENTROPY_SKIP_THRESHOLD = 4L * 1024 * 1024
    private const val PROBE_SAMPLE_BYTES = 512

    private val OPAQUE_BLOB_EXTENSIONS = setOf("", "bin", "dat")
    private val random = SecureRandom()

    fun tryInspect(
        adb: Adb,
        serial: String,
        remoteApk: String,
        remoteSize: Long,
    ): ApkContentAnalyzer.Findings? {
        if (remoteSize < STREAM_THRESHOLD_BYTES) return null

        val nonce = ByteArray(6).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        val maxTransferBytes = (remoteSize * 65L) / 100L
        val script = buildDeviceStreamScript(remoteApk, maxTransferBytes, nonce)

        val label = remoteApk.substringAfterLast('/')
        val evidence = mutableListOf<BinaryEvidence>()
        val models = mutableListOf<ModelArtifact>()
        var bytes = 0L
        var files = 0
        var manifestBytes: ByteArray? = null
        var arscBytes: ByteArray? = null
        var completed = false

        val ok = adb.execRawStreaming(
            args = listOf("-s", serial, "exec-out", "sh", "-c", script),
            timeoutSec = 600,
        ) { raw ->
            val input = BufferedInputStream(raw, 1 shl 16)
            val first = readAsciiLine(input) ?: return@execRawStreaming
            if (first != "OK") return@execRawStreaming

            while (true) {
                val header = readAsciiLine(input) ?: return@execRawStreaming
                if (header == "DONE\t$nonce") {
                    completed = true
                    break
                }
                if (!header.startsWith("F\t")) return@execRawStreaming
                val parts = header.split('\t', limit = 3)
                if (parts.size != 3) return@execRawStreaming
                val entrySize = parts[1].toLongOrNull() ?: return@execRawStreaming
                val entryName = parts[2]
                if (entrySize < 0) return@execRawStreaming

                val bounded = BoundedInputStream(input, entrySize)
                when {
                    entryName == "AndroidManifest.xml" -> {
                        if (entrySize > MAX_MANIFEST_BYTES) return@execRawStreaming
                        manifestBytes = bounded.readAllBytes()
                    }
                    entryName == "resources.arsc" -> {
                        if (entrySize > MAX_ARSC_BYTES) return@execRawStreaming
                        arscBytes = bounded.readAllBytes()
                    }
                    else -> {
                        val container = if (entryName.endsWith(".so") || entryName.endsWith(".dex")) "APK_NATIVE" else "BUNDLE"
                        val path = "$label!/$entryName"
                        val leaf = entryName.substringAfterLast('/')
                        val ext = if ('.' in leaf) leaf.substringAfterLast('.').lowercase() else ""
                        val modelNamed = ModelDetector.sourcedModel(container, path, entrySize)?.also(models::add) != null
                        val codeLike = CODE_LIKE.containsMatchIn(entryName)
                        val probeOnly = !codeLike
                        val needLargeSample = ext in OPAQUE_BLOB_EXTENSIONS && entrySize > HIGH_ENTROPY_SKIP_THRESHOLD
                        val sampleSize = if (needLargeSample) PROBE_SAMPLE_BYTES else ContentProbe.HEADER_BYTES

                        val pushback = PushbackInputStream(bounded, sampleSize)
                        val sample = pushback.readNBytes(sampleSize)
                        val kind = ContentProbe.identify(sample)
                        when {
                            kind?.isModel == true -> {
                                models += ModelArtifact(
                                    format = kind.label,
                                    category = if (kind.name in setOf("GGUF", "GGML", "SAFETENSORS")) ModelCategory.LLM else ModelDetector.categoryFor(path),
                                    container = container,
                                    path = path,
                                    sizeBytes = entrySize,
                                    evidence = listOf("文件头魔数识别为 ${kind.label}"),
                                )
                                files++
                                bytes += entrySize
                            }
                            ContentProbe.isSkippableResource(sample) -> {
                                if (modelNamed) {
                                    files++
                                    bytes += entrySize
                                }
                            }
                            probeOnly && kind?.isCode != true -> {
                                if (modelNamed) {
                                    files++
                                    bytes += entrySize
                                }
                            }
                            needLargeSample && kind == null && looksLikeOpaqueBinaryNoise(sample) -> {
                                if (modelNamed) {
                                    files++
                                    bytes += entrySize
                                }
                            }
                            else -> {
                                pushback.unread(sample)
                                BinaryScanner.scan(
                                    container = container,
                                    path = path,
                                    input = pushback,
                                    declaredSize = entrySize,
                                )?.let(evidence::add)
                                files++
                                bytes += entrySize
                            }
                        }
                    }
                }
                if (!bounded.drain()) return@execRawStreaming

                // Verify trailing frame delimiter so a truncated unzip -p never corrupts alignment.
                val sep = input.read()
                if (sep != '\n'.code) return@execRawStreaming
                val endLine = readAsciiLine(input) ?: return@execRawStreaming
                if (endLine != "E\t$nonce") return@execRawStreaming
            }
        }

        if (!ok || !completed) return null
        val displayName = manifestBytes?.let { ApkLabel.read(it, arscBytes) }
        return ApkContentAnalyzer.Findings(
            evidence = evidence,
            models = models.distinctBy { it.path },
            bytes = bytes,
            files = files,
            displayName = displayName,
        )
    }

    private fun buildDeviceStreamScript(remoteApk: String, maxTransferBytes: Long, nonce: String): String {
        val apk = shellQuote(remoteApk)
        return """
            APK=$apk
            TAB=${'$'}(printf '\t')
            LIST=${'$'}(unzip -l "${'$'}APK" 2>/dev/null | awk -v max_n=$MAX_STREAM_ENTRIES -v max_b=$maxTransferBytes '
              NF >= 4 && ${'$'}1 ~ /^[0-9]+$/ {
                sz = ${'$'}1 + 0
                name = ${'$'}4
                if (name ~ /\/$/) next
                l = tolower(name)
                # Fall back to the local APK reader before sending oversized label metadata.
                if ((name == "AndroidManifest.xml" && sz > $MAX_MANIFEST_BYTES) ||
                    (name == "resources.arsc" && sz > $MAX_ARSC_BYTES)) { bad = 1; exit }
                if (name == "AndroidManifest.xml" || name == "resources.arsc") {
                  n++; tot += sz; out[n] = sz "\t" name; next
                }
                if (l ~ /^meta-inf\//) next
                if (l ~ /\.(png|jpg|jpeg|gif|webp|heic|heif|avif|bmp|ico|svg|ktx|ktx2|astc|pkm|dds|tga|psd|mp4|mov|m4v|webm|mkv|avi|flv|ts|3gp|mp3|aac|m4a|wav|caf|ogg|opus|flac|amr|mid|midi|ttf|otf|ttc|woff|woff2|eot|pdf|car|nib|storyboardc|arsc|sf|rsa|dsa|ec|mf|pro|version)$/) next
                if (l ~ /^res\// && l !~ /^res\/raw\// && l ~ /\.xml$/) next
                model = (l ~ /\.(mnn(\.weight)?|gguf|ggml|safetensors|tflite|lite|onnx|ort|pte|ptl|task|rknn|tmfile|pdmodel|pdiparams|param|mindir|nb|dlc)$/)
                code = (l ~ /\.(so|dylib|dex|js|json|jsbundle|txt|plist|bin|dat|cfg|conf|xml)$/ || l ~ /\/[^\/.]+$/)
                if (!code && !model && sz < 1048576) next
                n++; tot += sz
                if (n > max_n || tot > max_b) { bad = 1; exit }
                out[n] = sz "\t" name
              }
              END {
                if (bad || n == 0) { print "SKIP"; exit }
                for (i = 1; i <= n; i++) print out[i]
              }
            ')
            case "${'$'}LIST" in
              ""|SKIP) printf 'SKIP\n'; exit 0 ;;
            esac
            printf 'OK\n'
            printf '%s\n' "${'$'}LIST" | while IFS="${'$'}TAB" read -r sz name; do
              [ -z "${'$'}name" ] && continue
              printf 'F\t%s\t%s\n' "${'$'}sz" "${'$'}name"
              unzip -p "${'$'}APK" "${'$'}name" 2>/dev/null
              printf '\nE\t%s\n' '$nonce'
            done
            printf 'DONE\t%s\n' '$nonce'
        """.trimIndent()
    }

    private fun readAsciiLine(input: InputStream): String? {
        val out = ByteArrayOutputStream(128)
        while (true) {
            val b = input.read()
            if (b < 0) return if (out.size() == 0) null else out.toString(Charsets.UTF_8)
            if (b == '\n'.code) {
                val bytes = out.toByteArray()
                val len = if (bytes.isNotEmpty() && bytes.last() == '\r'.code.toByte()) bytes.size - 1 else bytes.size
                return String(bytes, 0, len, Charsets.UTF_8)
            }
            out.write(b)
        }
    }

    private fun looksLikeOpaqueBinaryNoise(sample: ByteArray): Boolean {
        if (sample.size < 128) return false
        var nonPrintable = 0
        var run = 0
        var maxRun = 0
        for (raw in sample) {
            val b = raw.toInt() and 0xFF
            if (b == 0x09 || b == 0x0A || b == 0x0D || b in 0x20..0x7E) {
                run++
                if (run > maxRun) maxRun = run
            } else {
                nonPrintable++
                run = 0
            }
        }
        return nonPrintable * 100 / sample.size > 35 && maxRun < 12
    }

    private val CODE_LIKE = Regex("""(?i)(\.(so|dylib|dex|js|json|jsbundle|txt|plist|bin|dat|cfg|conf|xml)$|/[^/.]+$)""")

    private class BoundedInputStream(
        private val delegate: InputStream,
        private var remaining: Long,
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = delegate.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val want = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, want)
            if (n > 0) remaining -= n
            return n
        }

        fun drain(): Boolean {
            val buf = ByteArray(8192)
            while (remaining > 0) {
                val n = read(buf, 0, buf.size)
                if (n < 0) return false
            }
            return true
        }
    }
}
