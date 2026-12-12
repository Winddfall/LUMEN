package dev.lumen.ios

import dev.lumen.BinaryEvidence
import dev.lumen.ConfigArtifact
import dev.lumen.ModelArtifact
import dev.lumen.ModelCategory
import dev.lumen.RuntimeArtifact
import dev.lumen.ScanCoverage
import dev.lumen.SignalKind
import dev.lumen.WeakClue
import dev.lumen.adb.shellQuote
import dev.lumen.model.BinaryScanner
import dev.lumen.model.ConfigInspector
import dev.lumen.model.ContentProbe
import dev.lumen.model.ModelDetector
import dev.lumen.model.ZipDirectory
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.SecureRandom

/**
 * Content-level scan of one iOS app and its satellite containers.
 *
 * Phase A lists every file (path + size) and every bundle executable.
 * Phase B streams selected content: executables and text resources from the
 * bundle, and nearly every non-media file from Data / App Group containers.
 * Phase C fetches the central directory of large archives and the full bytes
 * of native code that was downloaded into the data container.
 *
 * Nothing is written to the device and nothing received is executed.
 */
class IosDeepScanner(
    private val ssh: IosRemote,
    private val limits: Limits = Limits(),
) {
    data class Limits(
        val maxBinaryBytes: Long = 768L * 1024 * 1024,
        val maxBundleTextBytes: Long = 4L * 1024 * 1024,
        val maxBundleTextTotal: Long = 256L * 1024 * 1024,
        val maxDataFileBytes: Long = 16L * 1024 * 1024,
        val maxDataTotal: Long = 1024L * 1024 * 1024,
        val zipTailBytes: Long = 4L * 1024 * 1024,
        val maxDownloadedCodeBytes: Long = 256L * 1024 * 1024,
        val timeoutSec: Long = 3_600,
    )

    data class Root(val container: String, val path: String)

    data class Result(
        val binaryEvidence: List<BinaryEvidence>,
        val models: List<ModelArtifact>,
        val runtimes: List<RuntimeArtifact>,
        val configs: List<ConfigArtifact>,
        val weakClues: List<WeakClue>,
        val coverage: ScanCoverage,
        val warnings: List<String>,
    )

    private data class Listed(val container: String, val size: Long, val path: String)

    private val nonce = ByteArray(8).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }

    fun scan(roots: List<Root>, includeSensitive: Boolean, progress: (String) -> Unit = {}): Result {
        val state = State(includeSensitive)

        progress("列出容器文件")
        val (listed, executables) = listFiles(roots, state)
        state.markNonEmptyModelDirectories(listed)

        val plan = planContent(listed, executables, state)
        progress("读取 ${plan.size} 个文件内容（可执行文件、文本资源、数据文件）")
        fetch(plan, state)

        val followUp = state.followUps.toList()
        if (followUp.isNotEmpty()) {
            progress("复查 ${followUp.size} 个压缩包/下载代码")
            fetch(followUp, state)
        }
        return state.result()
    }

    private enum class Purpose { BIN, TEXT, DATA, PROBE, ZIP, CODE }

    private data class Fetch(val purpose: Purpose, val container: String, val size: Long, val path: String) {
        val mode: String
            get() = when (purpose) {
                Purpose.PROBE -> "HEAD"
                Purpose.ZIP -> "TAIL"
                else -> "FULL"
            }
    }

    private fun listFiles(roots: List<Root>, state: State): Pair<List<Listed>, Set<String>> {
        val script = buildString {
            appendLine(SCRIPT_PRELUDE.replace("@N@", nonce))
            roots.forEach { root ->
                appendLine("ls_root ${shellQuote(root.container)} ${shellQuote(root.path)}")
                if (root.container == "BUNDLE") appendLine("exec_of ${shellQuote(root.path)}")
            }
            appendLine("info DONE")
        }
        val listed = mutableListOf<Listed>()
        val executables = linkedSetOf<String>()
        var done = false
        ssh.execStream(script, limits.timeoutSec) { input ->
            FrameStream(input, nonce).forEach(
                onList = { container, size, path -> listed += Listed(container, size, path) },
                onInfo = { info ->
                    when {
                        info == "DONE" -> done = true
                        info.startsWith("EXEC\t") -> executables += info.removePrefix("EXEC\t")
                        info.startsWith("WARN\t") -> state.warnings += info.removePrefix("WARN\t")
                    }
                },
            ) { _, _ -> }
        } ?: state.warnings.add("文件清单阶段 SSH 失败，深度扫描结果可能不完整")
        if (!done) state.warnings += "文件清单阶段没有返回完成标记，结果可能不完整"
        state.listedFiles = listed.size
        return listed to executables
    }

    private fun planContent(listed: List<Listed>, executables: Set<String>, state: State): List<Fetch> {
        val plan = mutableListOf<Fetch>()
        var bundleText = 0L
        var dataTotal = 0L
        for (file in listed.sortedBy { it.size }) {
            val name = file.path.substringAfterLast('/').lowercase()
            val ext = name.substringAfterLast('.', "")
            val modelNamed = ModelDetector.sourcedModel(file.container, file.path, file.size.takeIf { it > 0 }) != null
            if (file.container == "BUNDLE") {
                when {
                    file.path in executables || ext == "dylib" ->
                        if (file.size <= limits.maxBinaryBytes) {
                            plan += Fetch(Purpose.BIN, file.container, file.size, file.path)
                        } else {
                            state.skip("可执行文件超过读取上限：${file.path}")
                        }
                    ext in TEXT_EXTENSIONS && file.size <= limits.maxBundleTextBytes &&
                        bundleText + file.size <= limits.maxBundleTextTotal -> {
                        bundleText += file.size
                        plan += Fetch(Purpose.TEXT, file.container, file.size, file.path)
                    }
                    modelNamed || ext in ARCHIVE_EXTENSIONS || file.size >= PROBE_THRESHOLD ->
                        plan += Fetch(Purpose.PROBE, file.container, file.size, file.path)
                    else -> state.skippedFiles++
                }
                continue
            }
            // Data, App Group and extension containers: content first, names second.
            when {
                ext in MEDIA_EXTENSIONS && !modelNamed -> state.skippedFiles++
                file.size in 1..limits.maxDataFileBytes && dataTotal + file.size <= limits.maxDataTotal -> {
                    dataTotal += file.size
                    plan += Fetch(Purpose.DATA, file.container, file.size, file.path)
                }
                file.size > 0 -> plan += Fetch(Purpose.PROBE, file.container, file.size, file.path)
                else -> state.skippedFiles++
            }
        }
        if (bundleText >= limits.maxBundleTextTotal) state.notes += "Bundle 文本资源达到 ${limits.maxBundleTextTotal / 1024 / 1024} MiB 上限"
        if (dataTotal >= limits.maxDataTotal) state.notes += "数据容器读取达到 ${limits.maxDataTotal / 1024 / 1024} MiB 上限"
        return plan
    }

    private fun fetch(plan: List<Fetch>, state: State) {
        if (plan.isEmpty()) return
        val byPath = plan.associateBy { it.mode + "\t" + it.path }
        val script = buildString {
            appendLine(SCRIPT_PRELUDE.replace("@N@", nonce))
            plan.forEach { item ->
                val bytes = if (item.purpose == Purpose.ZIP) limits.zipTailBytes else ContentProbe.HEADER_BYTES.toLong()
                appendLine("emit ${item.mode} ${shellQuote(item.container)} ${item.size} $bytes ${shellQuote(item.path)}")
            }
            appendLine("info DONE")
        }
        var done = false
        ssh.execStream(script, limits.timeoutSec) { input ->
            FrameStream(input, nonce).forEach(
                onMissing = { path -> state.unreadable += path },
                onInfo = { if (it == "DONE") done = true },
            ) { header, content ->
                val item = byPath[header.mode + "\t" + header.path] ?: return@forEach
                try {
                    state.handle(item, content)
                } catch (error: Exception) {
                    state.warnings += "分析失败：${item.path}（${error.message ?: error::class.simpleName}）"
                }
            }
        } ?: state.warnings.add("内容读取阶段 SSH 失败，部分文件未分析")
        if (!done) state.warnings += "内容读取阶段没有返回完成标记，结果可能不完整"
    }

    private inner class State(private val includeSensitive: Boolean) {
        val evidence = mutableListOf<BinaryEvidence>()
        val models = mutableListOf<ModelArtifact>()
        val runtimes = mutableListOf<RuntimeArtifact>()
        val configs = mutableListOf<ConfigArtifact>()
        val weakClues = mutableListOf<WeakClue>()
        val warnings = mutableListOf<String>()
        val notes = mutableListOf<String>()
        val unreadable = mutableListOf<String>()
        val followUps = linkedSetOf<Fetch>()
        var listedFiles = 0
        var skippedFiles = 0
        private var binaries = 0
        private var binaryBytes = 0L
        private var dataFiles = 0
        private var dataBytes = 0L
        private var probed = 0
        private var archives = 0

        fun skip(message: String) {
            skippedFiles++
            notes += message
        }

        fun handle(item: Fetch, content: InputStream) {
            when (item.purpose) {
                Purpose.BIN, Purpose.CODE -> {
                    val found = BinaryScanner.scan(
                        item.container, item.path, content, item.size.takeIf { it > 0 }, includeSensitive,
                    )
                    binaries++
                    binaryBytes += item.size.coerceAtLeast(0)
                    found?.let(evidence::add)
                    if (item.purpose == Purpose.CODE) {
                        runtimes += RuntimeArtifact(
                            family = "下载的原生代码",
                            container = item.container,
                            path = item.path,
                            evidence = "数据容器中存在 Mach-O 可执行代码（应用运行后下载或解压）" +
                                if (found != null && BinaryScanner.isLlmCapable(found)) "，且包含 LLM 运行时符号" else "",
                        )
                    }
                }
                Purpose.TEXT, Purpose.DATA -> {
                    val bytes = content.readNBytes((limits.maxDataFileBytes + 1).toInt())
                    dataFiles++
                    dataBytes += bytes.size
                    analyseBytes(item, bytes)
                }
                Purpose.PROBE -> {
                    probed++
                    val header = content.readNBytes(ContentProbe.HEADER_BYTES)
                    onHeader(item, header)
                }
                Purpose.ZIP -> {
                    archives++
                    listArchive(item, content.readNBytes(limits.zipTailBytes.toInt()))
                }
            }
        }

        private fun analyseBytes(item: Fetch, bytes: ByteArray) {
            val kind = ContentProbe.identify(bytes.copyOf(minOf(bytes.size, ContentProbe.HEADER_BYTES)))
            if (kind?.isCode == true && item.container != "BUNDLE") {
                handle(item.copy(purpose = Purpose.CODE), ByteArrayInputStream(bytes))
                return
            }
            onHeader(item, bytes, fromFullRead = true)
            if (kind == ContentProbe.Kind.ZIP) {
                listArchive(item, bytes)
                return
            }
            BinaryScanner.scan(
                container = item.container,
                path = item.path,
                input = ByteArrayInputStream(bytes),
                declaredSize = bytes.size.toLong(),
                includeSensitive = includeSensitive,
                computeHash = { dev.lumen.model.sha256(bytes) },
            )?.let(evidence::add)
            if (bytes.size <= CONFIG_BYTES && looksLikeText(bytes)) {
                ConfigInspector.inspect(
                    container = "IOS_${item.container}",
                    path = item.path,
                    declaredSize = bytes.size.toLong(),
                    content = String(bytes, Charsets.UTF_8),
                    includeSensitive = includeSensitive,
                )?.let(configs::add)
            }
        }

        private fun onHeader(item: Fetch, header: ByteArray, fromFullRead: Boolean = false) {
            val kind = ContentProbe.identify(header) ?: run {
                // Large unnamed blob inside a model directory: worth a manual look.
                if (!fromFullRead && item.container != "BUNDLE" && item.size >= PROBE_THRESHOLD &&
                    MODEL_DIR.containsMatchIn(item.path)
                ) {
                    weakClues += WeakClue(
                        "unidentified-model-blob", item.path,
                        "模型目录中存在 ${item.size / 1024 / 1024} MiB 的未知格式文件（MNN 权重没有固定文件头）",
                    )
                }
                ModelDetector.sourcedModel("IOS_${item.container}", item.path, item.size.takeIf { it > 0 })
                    ?.let(models::add)
                return
            }
            when {
                kind.isModel -> models += ModelArtifact(
                    format = kind.label,
                    category = if (kind in LLM_KINDS) ModelCategory.LLM else ModelDetector.categoryFor(item.path),
                    container = "IOS_${item.container}",
                    path = item.path,
                    sizeBytes = item.size.takeIf { it > 0 },
                    evidence = listOf("文件头魔数识别为 ${kind.label}（不依赖文件扩展名）"),
                )
                kind == ContentProbe.Kind.ZIP && !fromFullRead && item.container != "BUNDLE" ->
                    followUps += item.copy(purpose = Purpose.ZIP)
                kind == ContentProbe.Kind.ZIP && !fromFullRead && MODEL_NAME.containsMatchIn(item.path) ->
                    followUps += item.copy(purpose = Purpose.ZIP)
                kind.isCode && item.container != "BUNDLE" && item.size <= limits.maxDownloadedCodeBytes ->
                    followUps += item.copy(purpose = Purpose.CODE)
                kind.isArchive && item.container != "BUNDLE" -> weakClues += WeakClue(
                    "staged-archive", item.path,
                    "数据容器中存在 ${kind.label}（${item.size / 1024} KiB），内容未展开检查",
                )
                else -> ModelDetector.sourcedModel("IOS_${item.container}", item.path, item.size.takeIf { it > 0 })
                    ?.let(models::add)
            }
        }

        private fun listArchive(item: Fetch, tail: ByteArray) {
            val entries = ZipDirectory.entries(tail)
            val modelEntries = entries.filter { ContentProbe.isModelEntry(it.name) }
            val archiveNamed = MODEL_NAME.containsMatchIn(item.path.substringAfterLast('/'))
            if (modelEntries.isEmpty() && !archiveNamed) return
            val category = when {
                (modelEntries.map { it.name } + item.path).any { ModelDetector.categoryFor(it) == ModelCategory.LLM } ||
                    modelEntries.any { it.name.contains("llm", true) || it.name.contains("lora", true) } -> ModelCategory.LLM
                else -> ModelDetector.categoryFor(item.path)
            }
            val total = modelEntries.sumOf { it.size }
            models += ModelArtifact(
                format = "压缩包内模型",
                category = category,
                container = "IOS_${item.container}",
                path = item.path,
                sizeBytes = item.size.takeIf { it > 0 },
                evidence = buildList {
                    add("ZIP 中央目录共 ${entries.size} 个条目，其中 ${modelEntries.size} 个是模型/分词器/配置（解压后约 ${total / 1024 / 1024} MiB）")
                    modelEntries.take(12).forEach { add("条目：${it.name}（${it.size} bytes）") }
                },
            )
        }

        /** A model-ish directory that actually holds files (Taobao keeps empty MNN* dirs otherwise). */
        fun markNonEmptyModelDirectories(listed: List<Listed>) {
            listed.filter { it.container != "BUNDLE" && it.size > 0 && !it.path.substringAfterLast('/').startsWith(".") }
                .mapNotNull { file -> MODEL_DIR.find(file.path)?.let { file.path.substring(0, it.range.last + 1) to file } }
                .groupBy({ it.first }, { it.second })
                .forEach { (directory, files) ->
                    weakClues += WeakClue(
                        "non-empty-model-directory", directory,
                        "模型/意图目录内有 ${files.size} 个文件，共 ${files.sumOf { it.size.coerceAtLeast(0) } / 1024} KiB",
                    )
                }
        }

        fun result(): Result {
            if (unreadable.isNotEmpty()) {
                warnings += "${unreadable.size} 个文件无法读取（Data Protection 或权限），例如：${unreadable.take(3).joinToString()}"
            }
            return Result(
                binaryEvidence = evidence,
                models = models.distinctBy { it.path },
                runtimes = runtimes.distinctBy { it.path },
                configs = configs.distinctBy { it.path },
                weakClues = weakClues.distinctBy { it.kind + it.path },
                coverage = ScanCoverage(
                    binariesScanned = binaries,
                    binaryBytes = binaryBytes,
                    dataFilesScanned = dataFiles,
                    dataBytes = dataBytes,
                    dataFilesSkipped = skippedFiles,
                    largeFilesProbed = probed,
                    archivesListed = archives,
                    notes = buildList {
                        add("清单文件 $listedFiles 个")
                        addAll(notes.distinct().take(20))
                    },
                ),
                warnings = warnings,
            )
        }
    }

    private fun looksLikeText(bytes: ByteArray): Boolean {
        val sample = bytes.copyOf(minOf(bytes.size, 512))
        return sample.isNotEmpty() && sample.count { it.toInt() == 0 } == 0
    }

    companion object {
        private const val PROBE_THRESHOLD = 1L * 1024 * 1024
        private const val CONFIG_BYTES = 2 * 1024 * 1024
        private val LLM_KINDS = setOf(ContentProbe.Kind.GGUF, ContentProbe.Kind.GGML, ContentProbe.Kind.SAFETENSORS)
        private val MODEL_DIR = Regex(
            """/(?:[^/]*(?:mnn|llm|qwen|lora|rerank|userintent|intents?model|tbintents|ngintent|aimodel|mlmodel)[^/]*)(?=/)""",
            RegexOption.IGNORE_CASE,
        )
        private val MODEL_NAME = Regex("""(?i)(qwen|llm|lora|mnn|gguf|gemma|llama|rerank|intent|embedding)""")
        private val TEXT_EXTENSIONS = setOf(
            "json", "js", "txt", "plist", "cfg", "conf", "ini", "properties", "yaml", "yml", "xml",
            "strings", "jinja", "tmpl", "template", "md", "html", "css", "csv", "toml", "wasm", "lua",
        )
        private val ARCHIVE_EXTENSIONS = setOf("zip", "gz", "tgz", "tar", "7z", "xz", "bundle", "dat", "bin", "pak")
        private val MEDIA_EXTENSIONS = setOf(
            "png", "jpg", "jpeg", "gif", "webp", "heic", "heif", "avif", "bmp", "ico", "svg",
            "mp4", "mov", "m4v", "webm", "mp3", "aac", "m4a", "wav", "caf", "ogg", "flac",
            "ttf", "otf", "woff", "woff2", "pdf", "car", "nib", "storyboardc",
        )

        /**
         * Shared device-side helpers. Only reads files; `stat`, `head`, `tail`,
         * `cat`, `find` and `plutil` are the sole commands used.
         */
        private val SCRIPT_PRELUDE = """
            N='@N@'
            T=$(printf '\t')
            info() { printf '\n#LUMEN-INFO-%s\t%s\n' "${'$'}N" "${'$'}1"; }
            ls_root() {
              [ -d "${'$'}2" ] || { info "WARN${'$'}T容器不存在：${'$'}2"; return; }
              find "${'$'}2" -type f 2>/dev/null | while IFS= read -r f; do
                s=${'$'}(stat -f %z "${'$'}f" 2>/dev/null || echo -1)
                printf '#LUMEN-LS-%s\t%s\t%s\t%s\n' "${'$'}N" "${'$'}1" "${'$'}s" "${'$'}f"
              done
            }
            exec_of() {
              find "${'$'}1" -name Info.plist -type f 2>/dev/null | while IFS= read -r p; do
                d=${'$'}{p%/*}
                e=${'$'}(plutil -extract CFBundleExecutable raw -o - "${'$'}p" 2>/dev/null | head -1)
                [ -z "${'$'}e" ] && e=${'$'}(plutil -key CFBundleExecutable "${'$'}p" 2>/dev/null | head -1)
                [ -n "${'$'}e" ] && [ -f "${'$'}d/${'$'}e" ] && info "EXEC${'$'}T${'$'}d/${'$'}e"
              done
            }
            emit() {
              mode=${'$'}1; container=${'$'}2; size=${'$'}3; n=${'$'}4; f=${'$'}5
              if [ ! -r "${'$'}f" ]; then printf '\n#LUMEN-MISS-%s\t%s\n' "${'$'}N" "${'$'}f"; return; fi
              printf '\n#LUMEN-FILE-%s\t%s\t%s\t%s\t%s\n' "${'$'}N" "${'$'}mode" "${'$'}container" "${'$'}size" "${'$'}f"
              case "${'$'}mode" in
                HEAD) head -c "${'$'}n" "${'$'}f" 2>/dev/null ;;
                TAIL) tail -c "${'$'}n" "${'$'}f" 2>/dev/null ;;
                *) cat "${'$'}f" 2>/dev/null ;;
              esac
              printf '\n#LUMEN-END-%s\n' "${'$'}N"
            }
        """.trimIndent()
    }
}
