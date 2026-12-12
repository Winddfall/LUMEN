package dev.lumen.model

import dev.lumen.BinaryEvidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import java.io.File
import java.io.InputStream
import java.io.PushbackInputStream
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Inspects files inside an APK pulled from a connected Android device. Nothing is executed.
 */
object ApkContentAnalyzer {
    private val CODE_LIKE = Regex("""(?i)(\.(so|dylib|dex|js|json|jsbundle|txt|plist|bin|dat|cfg|conf|xml)$|/[^/.]+$)""")
    private const val PROBE_THRESHOLD = 1L shl 20
    private const val PARALLEL_MIN_ENTRIES = 4
    private const val PARALLEL_MIN_BYTES = 4L shl 20

    private val MEDIA_AND_RESOURCE_EXTENSIONS = setOf(
        // Images & textures
        "png", "jpg", "jpeg", "gif", "webp", "heic", "heif", "avif", "bmp", "ico", "svg",
        "ktx", "ktx2", "astc", "pkm", "dds", "tga", "psd",
        // Video
        "mp4", "mov", "m4v", "webm", "mkv", "avi", "flv", "ts", "3gp",
        // Audio
        "mp3", "aac", "m4a", "wav", "caf", "ogg", "opus", "flac", "amr", "mid", "midi",
        // Fonts & documents
        "ttf", "otf", "ttc", "woff", "woff2", "eot", "pdf", "car", "nib", "storyboardc",
        // Compiled Android resources & JAR signature metadata
        "arsc", "sf", "rsa", "dsa", "ec", "mf", "pro", "version",
    )

    data class Findings(
        val evidence: List<BinaryEvidence>,
        val models: List<ModelArtifact>,
        val bytes: Long,
        val files: Int,
    )

    private data class EntryOutcome(
        val evidence: BinaryEvidence? = null,
        val models: List<ModelArtifact> = emptyList(),
        val bytes: Long = 0L,
        val counted: Boolean = false,
    )

    fun inspect(target: File, includeSensitive: Boolean, parallelEntries: Boolean = true): Findings {
        require(target.exists()) { "文件不存在：${target.absolutePath}" }
        val evidence = mutableListOf<BinaryEvidence>()
        val models = mutableListOf<ModelArtifact>()
        var bytes = 0L
        var files = 0

        fun record(outcome: EntryOutcome) {
            if (outcome.counted) {
                files++
                bytes += outcome.bytes
            }
            outcome.evidence?.let(evidence::add)
            models += outcome.models
        }

        when {
            target.isDirectory -> target.walkTopDown().filter { it.isFile }.forEach { file ->
                val rel = file.relativeTo(target).path
                val ext = rel.substringAfterLast('/').substringAfterLast('.', "").lowercase()
                val modelNamed = ModelDetector.sourcedModel("DATA", rel, file.length()) != null
                if (ext in MEDIA_AND_RESOURCE_EXTENSIONS && !modelNamed) return@forEach
                record(
                    inspectEntry(
                        container = if (isCode(file)) "BUNDLE" else "DATA",
                        path = rel,
                        size = file.length(),
                        probeOnly = !CODE_LIKE.containsMatchIn(rel) && !modelNamed,
                        includeSensitive = includeSensitive,
                    ) { file.inputStream() }
                )
            }
            isArchive(target) -> ZipFile(target).use { zip ->
                val candidates = mutableListOf<Pair<ZipEntry, Boolean>>()
                var totalCandidateBytes = 0L
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    val leaf = name.substringAfterLast('/')
                    val ext = leaf.substringAfterLast('.', "").lowercase()
                    val modelNamed = ModelDetector.sourcedModel("APK", name, entry.size) != null

                    if (ext in MEDIA_AND_RESOURCE_EXTENSIONS && !modelNamed) continue
                    if (name.startsWith("META-INF/") && !modelNamed) continue

                    val codeLike = CODE_LIKE.containsMatchIn(name)
                    if (!codeLike && !modelNamed && entry.size in 0 until PROBE_THRESHOLD) continue

                    val probeOnly = !codeLike
                    candidates += entry to probeOnly
                    if (!probeOnly && entry.size > 0) totalCandidateBytes += entry.size
                }

                fun analyzeZipEntry(entry: ZipEntry, probeOnly: Boolean): EntryOutcome {
                    val name = entry.name
                    val container = if (name.endsWith(".so") || name.endsWith(".dex")) "APK_NATIVE" else "BUNDLE"
                    return inspectEntry(
                        container = container,
                        path = "${target.name}!/$name",
                        size = entry.size.takeIf { it >= 0 },
                        probeOnly = probeOnly,
                        includeSensitive = includeSensitive,
                    ) { zip.getInputStream(entry) }
                }

                val threads = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
                if (parallelEntries && threads > 1 && candidates.size >= PARALLEL_MIN_ENTRIES && totalCandidateBytes >= PARALLEL_MIN_BYTES) {
                    val pool = Executors.newFixedThreadPool(minOf(threads, candidates.size))
                    try {
                        val futures = candidates.map { (entry, probeOnly) ->
                            pool.submit(Callable { analyzeZipEntry(entry, probeOnly) })
                        }
                        futures.forEach { record(it.get()) }
                    } finally {
                        pool.shutdownNow()
                    }
                } else {
                    candidates.forEach { (entry, probeOnly) ->
                        record(analyzeZipEntry(entry, probeOnly))
                    }
                }
            }
            else -> record(
                inspectEntry(
                    container = "BUNDLE",
                    path = target.absolutePath,
                    size = target.length(),
                    probeOnly = false,
                    includeSensitive = includeSensitive,
                ) { target.inputStream() }
            )
        }
        return Findings(evidence, models.distinctBy { it.path }, bytes, files)
    }

    private fun inspectEntry(
        container: String,
        path: String,
        size: Long?,
        probeOnly: Boolean,
        includeSensitive: Boolean,
        open: () -> InputStream,
    ): EntryOutcome {
        val foundModels = mutableListOf<ModelArtifact>()
        ModelDetector.sourcedModel(container, path, size)?.let(foundModels::add)

        PushbackInputStream(open(), ContentProbe.HEADER_BYTES).use { input ->
            val header = input.readNBytes(ContentProbe.HEADER_BYTES)
            val kind = ContentProbe.identify(header)
            if (kind?.isModel == true) {
                foundModels += ModelArtifact(
                    format = kind.label,
                    category = if (kind.name in setOf("GGUF", "GGML", "SAFETENSORS")) ModelCategory.LLM else ModelDetector.categoryFor(path),
                    container = container,
                    path = path,
                    sizeBytes = size,
                    evidence = listOf("文件头魔数识别为 ${kind.label}"),
                )
                return EntryOutcome(models = foundModels, bytes = size ?: 0L, counted = true)
            }
            if (ContentProbe.isSkippableResource(header)) {
                return EntryOutcome(models = foundModels, bytes = if (foundModels.isNotEmpty()) size ?: 0L else 0L, counted = foundModels.isNotEmpty())
            }
            if (probeOnly && kind?.isCode != true) {
                return EntryOutcome(models = foundModels, bytes = if (foundModels.isNotEmpty()) size ?: 0L else 0L, counted = foundModels.isNotEmpty())
            }
            input.unread(header)
            val evidence = BinaryScanner.scan(
                container = container,
                path = path,
                input = input,
                declaredSize = size,
                includeSensitive = includeSensitive,
                computeHash = { sha256Stream(open) },
            )
            return EntryOutcome(evidence = evidence, models = foundModels, bytes = size ?: 0L, counted = true)
        }
    }

    private fun sha256Stream(open: () -> InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(1 shl 16)
        open().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n > 0) digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun isArchive(file: File): Boolean =
        file.extension.lowercase() in setOf("ipa", "apk", "zip", "aab", "xapk", "apks") ||
            file.inputStream().use { ContentProbe.identify(it.readNBytes(8)) == ContentProbe.Kind.ZIP }

    private fun isCode(file: File): Boolean = file.inputStream().use {
        ContentProbe.identify(it.readNBytes(8))?.isCode == true
    }
}
