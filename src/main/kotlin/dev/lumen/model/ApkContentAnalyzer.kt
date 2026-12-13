package dev.lumen.model

import dev.lumen.BinaryEvidence
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import java.io.File
import java.io.InputStream
import java.io.PushbackInputStream
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Inspects files inside an APK pulled from a connected Android device. Nothing is executed.
 */
object ApkContentAnalyzer {
    private val CODE_LIKE = Regex("""(?i)(\.(so|dylib|dex|js|json|jsbundle|txt|plist|bin|dat|cfg|conf|xml)$|/[^/.]+$)""")
    private const val PROBE_THRESHOLD = 1L shl 20
    private const val HIGH_ENTROPY_SKIP_THRESHOLD = 4L shl 20
    private const val PROBE_SAMPLE_BYTES = 512
    private const val PARALLEL_MIN_ENTRIES = 4
    private const val PARALLEL_MIN_BYTES = 4L shl 20

    private val OPAQUE_BLOB_EXTENSIONS = setOf("", "bin", "dat")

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
        val displayName: String? = null,
    )

    private data class EntryOutcome(
        val evidence: BinaryEvidence? = null,
        val models: List<ModelArtifact> = emptyList(),
        val bytes: Long = 0L,
        val counted: Boolean = false,
    )

    fun inspect(
        target: File,
        parallelEntries: Boolean = true,
        entryExecutor: ExecutorService? = null,
    ): Findings {
        require(target.exists()) { "文件不存在：${target.absolutePath}" }
        val evidence = mutableListOf<BinaryEvidence>()
        val models = mutableListOf<ModelArtifact>()
        var bytes = 0L
        var files = 0
        var displayName: String? = null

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
                val leaf = rel.substringAfterLast('/')
                val ext = leaf.substringAfterLast('.', "").lowercase()
                val modelNamed = ModelDetector.sourcedModel("DATA", rel, file.length()) != null
                if (ext in MEDIA_AND_RESOURCE_EXTENSIONS && !modelNamed) return@forEach
                record(
                    inspectEntry(
                        container = if (isCode(file)) "BUNDLE" else "DATA",
                        path = rel,
                        ext = ext,
                        size = file.length(),
                        probeOnly = !CODE_LIKE.containsMatchIn(rel) && !modelNamed,
                    ) { file.inputStream() }
                )
            }
            isArchive(target) -> ZipFile(target).use { zip ->
                displayName = ApkLabel.read(zip)
                val candidates = mutableListOf<Triple<ZipEntry, String, Boolean>>()
                var totalCandidateBytes = 0L
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    val leaf = name.substringAfterLast('/')
                    val ext = if ('.' in leaf) leaf.substringAfterLast('.').lowercase() else ""
                    val modelNamed = ModelDetector.sourcedModel("APK", name, entry.size) != null

                    if (ext in MEDIA_AND_RESOURCE_EXTENSIONS && !modelNamed) continue
                    if (name.startsWith("META-INF/") && !modelNamed) continue
                    // Compiled Android binary XML (AXML): skip opening thousands of Zip streams.
                    if (!modelNamed && isCompiledAndroidXml(name, ext)) continue

                    val codeLike = CODE_LIKE.containsMatchIn(name)
                    if (!codeLike && !modelNamed && entry.size in 0 until PROBE_THRESHOLD) continue

                    val probeOnly = !codeLike
                    candidates += Triple(entry, ext, probeOnly)
                    if (!probeOnly && entry.size > 0) totalCandidateBytes += entry.size
                }

                fun analyzeZipEntry(entry: ZipEntry, ext: String, probeOnly: Boolean): EntryOutcome {
                    val name = entry.name
                    val container = if (name.endsWith(".so") || name.endsWith(".dex")) "APK_NATIVE" else "BUNDLE"
                    return inspectEntry(
                        container = container,
                        path = "${target.name}!/$name",
                        ext = ext,
                        size = entry.size.takeIf { it >= 0 },
                        probeOnly = probeOnly,
                    ) { zip.getInputStream(entry) }
                }

                val shouldParallelize = parallelEntries &&
                    candidates.size >= PARALLEL_MIN_ENTRIES &&
                    totalCandidateBytes >= PARALLEL_MIN_BYTES
                if (shouldParallelize && entryExecutor != null) {
                    val futures = candidates.map { (entry, ext, probeOnly) ->
                        entryExecutor.submit(Callable { analyzeZipEntry(entry, ext, probeOnly) })
                    }
                    futures.forEach { record(it.get()) }
                } else if (shouldParallelize) {
                    val threads = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
                    if (threads > 1) {
                        val pool = Executors.newFixedThreadPool(minOf(threads, candidates.size))
                        try {
                            val futures = candidates.map { (entry, ext, probeOnly) ->
                                pool.submit(Callable { analyzeZipEntry(entry, ext, probeOnly) })
                            }
                            futures.forEach { record(it.get()) }
                        } finally {
                            pool.shutdownNow()
                        }
                    } else {
                        candidates.forEach { (entry, ext, probeOnly) ->
                            record(analyzeZipEntry(entry, ext, probeOnly))
                        }
                    }
                } else {
                    candidates.forEach { (entry, ext, probeOnly) ->
                        record(analyzeZipEntry(entry, ext, probeOnly))
                    }
                }
            }
            else -> record(
                inspectEntry(
                    container = "BUNDLE",
                    path = target.absolutePath,
                    ext = target.extension.lowercase(),
                    size = target.length(),
                    probeOnly = false,
                ) { target.inputStream() }
            )
        }
        return Findings(evidence, models.distinctBy { it.path }, bytes, files, displayName)
    }

    private fun isCompiledAndroidXml(name: String, ext: String): Boolean {
        if (ext != "xml") return false
        if (name == "AndroidManifest.xml") return true
        return name.startsWith("res/") && !name.startsWith("res/raw/")
    }

    private fun inspectEntry(
        container: String,
        path: String,
        ext: String,
        size: Long?,
        probeOnly: Boolean,
        open: () -> InputStream,
    ): EntryOutcome {
        val foundModels = mutableListOf<ModelArtifact>()
        ModelDetector.sourcedModel(container, path, size)?.let(foundModels::add)

        val needLargeSample = ext in OPAQUE_BLOB_EXTENSIONS && (size ?: 0L) > HIGH_ENTROPY_SKIP_THRESHOLD
        val sampleSize = if (needLargeSample) PROBE_SAMPLE_BYTES else ContentProbe.HEADER_BYTES
        PushbackInputStream(open(), sampleSize).use { input ->
            val sample = input.readNBytes(sampleSize)
            val kind = ContentProbe.identify(sample)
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
            if (ContentProbe.isSkippableResource(sample)) {
                return EntryOutcome(models = foundModels, bytes = if (foundModels.isNotEmpty()) size ?: 0L else 0L, counted = foundModels.isNotEmpty())
            }
            if (probeOnly && kind?.isCode != true) {
                return EntryOutcome(models = foundModels, bytes = if (foundModels.isNotEmpty()) size ?: 0L else 0L, counted = foundModels.isNotEmpty())
            }
            if (needLargeSample && kind == null && looksLikeOpaqueBinaryNoise(sample)) {
                return EntryOutcome(models = foundModels, bytes = if (foundModels.isNotEmpty()) size ?: 0L else 0L, counted = foundModels.isNotEmpty())
            }
            input.unread(sample)
            val evidence = BinaryScanner.scan(
                container = container,
                path = path,
                input = input,
                declaredSize = size,
                computeHash = { sha256Stream(open) },
            )
            return EntryOutcome(evidence = evidence, models = foundModels, bytes = size ?: 0L, counted = true)
        }
    }

    /**
     * Heuristic for large extension-less / `.bin` / `.dat` asset blobs (encrypted game packs,
     * offline maps, compressed audio): high ratio of non-printable bytes and no sustained ASCII text.
     */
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
