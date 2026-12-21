package dev.lumen.device

import dev.lumen.AppScan
import dev.lumen.BackgroundCapability
import dev.lumen.BinaryEvidence
import dev.lumen.ConfigArtifact
import dev.lumen.DeviceInfo
import dev.lumen.ModelArtifact
import dev.lumen.PackageRecord
import dev.lumen.RuntimeArtifact
import dev.lumen.ScanCoverage
import dev.lumen.WeakClue
import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import dev.lumen.android.DumpsysParser
import dev.lumen.android.PackageInventory
import dev.lumen.model.ApkContentAnalyzer
import dev.lumen.model.ApkScanCache
import dev.lumen.model.ApkStreamExtractor
import dev.lumen.model.ConfigInspector
import dev.lumen.model.ModelDetector
import dev.lumen.risk.CapabilityAssessor
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.PriorityBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class ScanProgress(
    val completed: Int,
    val total: Int,
    val packageName: String,
    val phase: String = "scan",
)

data class DeviceScanResult(
    val apps: List<AppScan>,
    val completedPackages: Set<String>,
    val failedPackages: Set<String>,
    val globalWarnings: List<String>,
)

class DeviceScanner(
    private val adb: Adb,
    private val cache: ApkScanCache? = ApkScanCache(),
) {
    fun canReadApkEntries(serial: String): Boolean {
        val result = ScanConnection(adb, serial).read { adb.shell(serial, "command -v unzip", timeoutSec = 15) }
        return result.ok && result.output.lineSequence().any { it.trim().endsWith("/unzip") }
    }

    fun listPackages(serial: String): List<PackageRecord> {
        val connection = ScanConnection(adb, serial)
        for (command in listOf("pm list packages -f -U --show-versioncode", "pm list packages -f")) {
            val list = connection.read { adb.shell(serial, command, timeoutSec = 120) }
            // A disconnected shell may have printed a valid but incomplete prefix.
            if (list.ok) PackageInventory.parse(list.output).takeIf { it.isNotEmpty() }?.let { return it }
        }
        throw LumenDeviceException(
            "无法读取完整的应用清单",
            "请检查数据线和手机授权，运行 lumen doctor 后再试。",
        )
    }

    fun scan(
        device: DeviceInfo,
        packages: List<PackageRecord>,
        useCache: Boolean = System.getenv("LUMEN_NO_CACHE") != "1",
        onProgress: (ScanProgress) -> Unit = {},
    ): DeviceScanResult {
        if (packages.isEmpty()) {
            return DeviceScanResult(emptyList(), emptySet(), emptySet(), listOf("没有符合条件的应用"))
        }

        val warnings = mutableListOf<String>()
        val progressLock = Any()
        val finishedApps = AtomicInteger(0)
        val connection = ScanConnection(adb, device.serial) { phase ->
            synchronized(progressLock) {
                onProgress(ScanProgress(finishedApps.get(), packages.size, "", phase))
            }
        }
        val transfer = ApkTransfer(adb, connection)
        val dumpsysExecutor = Executors.newSingleThreadExecutor()
        val dumpsysFuture = dumpsysExecutor.submit(java.util.concurrent.Callable {
            val dump = connection.read { adb.shell(device.serial, "dumpsys package", timeoutSec = 600) }
            dump.ok to if (dump.ok) DumpsysParser.parse(dump.output) else emptyMap()
        })

        val nonce = System.nanoTime().toString()
        val mutable = packages.associateTo(linkedMapOf()) { it.packageName to MutableAppScan(it) }
        val failed = linkedSetOf<String>()
        val activeCache = if (useCache) cache else null

        val pullDir = Files.createTempDirectory("lumen-apk-").toFile()
        val workers = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        val pullWorkers = 4
        val inFlightSlots = Semaphore((workers + 4).coerceAtLeast(6))
        val puller = ThreadPoolExecutor(
            pullWorkers,
            pullWorkers,
            0L,
            TimeUnit.MILLISECONDS,
            PriorityBlockingQueue(),
        )
        val analyzer = Executors.newFixedThreadPool(workers)
        val entryPool = Executors.newFixedThreadPool(workers)
        val pullSeq = AtomicLong(0L)
        val packageFutures = linkedMapOf<String, List<CompletableFuture<ApkAnalysisOutcome>>>()
        val progressFutures = mutableListOf<CompletableFuture<Void>>()

        fun reportDone(pkg: String) {
            synchronized(progressLock) {
                onProgress(ScanProgress(finishedApps.incrementAndGet(), packages.size, pkg, phase = "scan"))
            }
        }

        fun submitPackage(state: MutableAppScan) {
            val targetApks = state.apkPaths.filter { it !in state.skippedResourceApks }
            if (targetApks.isEmpty()) {
                packageFutures[state.packageName] = emptyList()
                reportDone(state.packageName)
                return
            }
            val futures = targetApks.mapIndexed { apkIndex, remote ->
                val meta = state.apkMeta[remote]
                val remoteSize = meta?.first
                val cacheKey = ApkScanCache.Key(
                    packageName = state.packageName,
                    versionCode = state.versionCode,
                    remotePath = remote,
                    sizeBytes = remoteSize,
                    mtimeSec = meta?.second,
                )
                val cached = activeCache?.get(cacheKey)
                if (cached != null) {
                    return@mapIndexed CompletableFuture.completedFuture<ApkAnalysisOutcome>(
                        ApkAnalysisOutcome.Ok(
                            displayName = cached.displayName,
                            evidence = cached.evidence,
                            models = cached.models,
                            bytes = cached.bytes,
                            files = cached.files,
                            fromCache = true,
                        )
                    )
                }

                val local = File(pullDir, "${state.packageName}-$apkIndex.apk")
                val resultFuture = CompletableFuture<ApkAnalysisOutcome>()
                val priorityBytes = remoteSize ?: 0L
                puller.execute(
                    PrioritizedTask(priorityBytes, pullSeq.incrementAndGet()) {
                        // Fast path for large APKs: stream only code/model/config entries over adb exec-out.
                        if (connection.isAvailable() && !connection.hasReconnected &&
                            remoteSize != null && remoteSize >= ApkStreamExtractor.STREAM_THRESHOLD_BYTES
                        ) {
                            val streamed = try {
                                ApkStreamExtractor.tryInspect(
                                    adb = adb,
                                    serial = device.serial,
                                    remoteApk = remote,
                                    remoteSize = remoteSize,
                                )
                            } catch (_: Exception) {
                                null
                            }
                            if (streamed != null) {
                                activeCache?.put(
                                    cacheKey,
                                    ApkScanCache.Entry(
                                        displayName = streamed.displayName,
                                        evidence = streamed.evidence,
                                        models = streamed.models,
                                        bytes = streamed.bytes,
                                        files = streamed.files,
                                    ),
                                )
                                resultFuture.complete(
                                    ApkAnalysisOutcome.Ok(
                                        displayName = streamed.displayName,
                                        evidence = streamed.evidence,
                                        models = streamed.models,
                                        bytes = streamed.bytes,
                                        files = streamed.files,
                                        fromCache = false,
                                        streamed = true,
                                    )
                                )
                                return@PrioritizedTask
                            }
                        }

                        try {
                            inFlightSlots.acquire()
                        } catch (error: InterruptedException) {
                            Thread.currentThread().interrupt()
                            resultFuture.completeExceptionally(error)
                            return@PrioritizedTask
                        }
                        val downloadFailure = ApkAnalysisOutcome.Warning("深度扫描无法拉取 APK：$remote")
                        fun download() = transfer.download(remote, local, remoteSize, meta?.second)
                        try {
                            if (!download()) {
                                resultFuture.complete(downloadFailure)
                                local.delete()
                                inFlightSlots.release()
                                return@PrioritizedTask
                            }
                            analyzer.submit {
                                try {
                                    fun inspect() = ApkContentAnalyzer.inspect(
                                        target = local,
                                        parallelEntries = true,
                                        entryExecutor = entryPool,
                                    )
                                    val findings = try {
                                        inspect()
                                    } catch (_: IOException) {
                                        // A damaged ZIP must not populate the cache. Retry only this APK.
                                        local.delete()
                                        if (!connection.retry(disconnected = false) || !download()) {
                                            resultFuture.complete(downloadFailure)
                                            return@submit
                                        }
                                        inspect()
                                    }
                                    val label = remote.substringAfterLast('/')
                                    val normalizedEvidence = findings.evidence.map {
                                        it.copy(path = it.path.replaceFirst(local.name, label))
                                    }
                                    val normalizedModels = findings.models.map {
                                        it.copy(path = it.path.replaceFirst(local.name, label))
                                    }
                                    activeCache?.put(
                                        cacheKey,
                                        ApkScanCache.Entry(
                                            displayName = findings.displayName,
                                            evidence = normalizedEvidence,
                                            models = normalizedModels,
                                            bytes = findings.bytes,
                                            files = findings.files,
                                        ),
                                    )
                                    resultFuture.complete(
                                        ApkAnalysisOutcome.Ok(
                                            displayName = findings.displayName,
                                            evidence = normalizedEvidence,
                                            models = normalizedModels,
                                            bytes = findings.bytes,
                                            files = findings.files,
                                            fromCache = false,
                                        )
                                    )
                                } catch (error: Exception) {
                                    resultFuture.complete(
                                        ApkAnalysisOutcome.Warning(
                                            "深度扫描分析失败：$remote"
                                        )
                                    )
                                } catch (error: Throwable) {
                                    resultFuture.completeExceptionally(error)
                                } finally {
                                    local.delete()
                                    inFlightSlots.release()
                                }
                            }
                        } catch (error: Throwable) {
                            local.delete()
                            inFlightSlots.release()
                            if (error is Exception && error !is InterruptedException) resultFuture.complete(downloadFailure)
                            else resultFuture.completeExceptionally(error)
                        }
                    }
                )
                resultFuture
            }
            packageFutures[state.packageName] = futures
            progressFutures += CompletableFuture.allOf(*futures.toTypedArray()).whenComplete { _, _ ->
                reportDone(state.packageName)
            }
        }

        try {
            failed += scanBatches(connection, packages, mutable, nonce, ::submitPackage)
            for (pkg in failed) {
                val state = mutable.getValue(pkg)
                // Keep any partial evidence, but never promote the package to a success.
                if (state.deviceDone) submitPackage(state) else reportDone(pkg)
            }

            val configRequests = mutableListOf<Triple<MutableAppScan, String, Long?>>()
            for ((_, state) in mutable) {
                for ((path, size) in state.configCandidates) {
                    if (configRequests.size >= MAX_CONFIG_READS || (size ?: 0L) > MAX_CONFIG_BYTES) continue
                    configRequests += Triple(state, path, size)
                }
            }
            val configReads = configRequests.size
            if (configRequests.isNotEmpty()) {
                readConfigCandidatesBatch(connection, configRequests, nonce)
            }

            val (dumpOk, metadata) = try {
                dumpsysFuture.get()
            } catch (error: ExecutionException) {
                false to emptyMap()
            }
            if (!dumpOk) warnings += "dumpsys package 读取失败，权限和后台能力信息可能缺失"

            for ((packageName, state) in mutable) {
                val meta = metadata[packageName]
                val manifestPermissions = meta?.permissions.orEmpty()
                val background = manifestPermissions
                    .filter { it in BACKGROUND_PERMISSIONS }
                    .map { BackgroundCapability(BACKGROUND_PERMISSIONS.getValue(it), it) }

                state.background += background
                state.permissions += manifestPermissions
                state.installer = meta?.installer
                state.sharedUser = meta?.sharedUser
                if (state.versionCode == null) state.versionCode = meta?.versionCode
                if (state.uid == null) state.uid = meta?.appId?.toLongOrNull()

                val futures = packageFutures[packageName].orEmpty()
                var bytes = 0L
                var files = 0
                var pulled = 0
                var streamedCount = 0
                var cachedHits = 0
                for (future in futures) {
                    val outcome = try {
                        future.get()
                    } catch (error: ExecutionException) {
                        throw error.cause ?: error
                    }
                    when (outcome) {
                        is ApkAnalysisOutcome.Warning -> {
                            state.warnings += outcome.message
                            failed += packageName
                        }
                        is ApkAnalysisOutcome.Ok -> {
                            if (state.displayName == null) state.displayName = outcome.displayName
                            state.binaryEvidence += outcome.evidence
                            state.models += outcome.models
                            bytes += outcome.bytes
                            files += outcome.files
                            when {
                                outcome.fromCache -> cachedHits++
                                outcome.streamed -> streamedCount++
                                else -> pulled++
                            }
                        }
                    }
                }
                if (pulled > 0 || streamedCount > 0 || cachedHits > 0) {
                    val parts = buildList {
                        if (pulled > 0) add("拉取 $pulled 个 APK")
                        if (streamedCount > 0) add("流式裁剪 $streamedCount 个大 APK")
                        if (cachedHits > 0) add("复用本地缓存 $cachedHits 个 APK")
                    }
                    val skippedNote = if (state.skippedResourceApks.isNotEmpty()) {
                        "；已跳过 ${state.skippedResourceApks.size} 个纯资源 split APK"
                    } else ""
                    state.coverage = ScanCoverage(
                        binariesScanned = files,
                        binaryBytes = bytes,
                        notes = listOf("深度扫描：已${parts.joinToString("、")}并分析 dex、原生库和资源内容$skippedNote；未读取 /data/data 私有目录"),
                    )
                }
            }

            progressFutures.forEach { it.join() }
            connection.summary()?.let(warnings::add)
            if (failed.size < mutable.size) {
                warnings += "深度扫描只分析 APK 内容，不能证明运行时下发的权重是否存在"
            }
            if (configReads >= MAX_CONFIG_READS) {
                warnings += "配置读取达到上限 $MAX_CONFIG_READS，部分线索未检查"
            }
        } finally {
            dumpsysExecutor.shutdownNow()
            puller.shutdownNow()
            analyzer.shutdownNow()
            entryPool.shutdownNow()
            pullDir.deleteRecursively()
        }

        val apps = mutable.values
            .map(MutableAppScan::toImmutable)
            .map { app ->
                if (app.binaryEvidence.isEmpty() && app.coverage == null) app
                else app.copy(verdict = CapabilityAssessor.assess(app))
            }
            .filter { it.hasScanClues || it.warnings.isNotEmpty() }
            .sortedWith(
                compareByDescending<AppScan> { it.modelArtifacts.isNotEmpty() || it.configArtifacts.any(ConfigArtifact::embeddedModel) }
                    .thenBy { it.packageName }
            )

        return DeviceScanResult(apps, mutable.keys - failed, failed, warnings)
    }

    /**
     * D acknowledges discovery only. Start deep analysis once per acknowledged app.
     * After a disconnect, replace the unfinished records so stale paths and partial
     * configuration lines cannot leak into the next attempt.
     */
    private fun scanBatches(
        connection: ScanConnection,
        packages: List<PackageRecord>,
        states: MutableMap<String, MutableAppScan>,
        nonce: String,
        submit: (MutableAppScan) -> Unit,
    ): Set<String> {
        val pending = packages.associateByTo(linkedMapOf()) { it.packageName }
        val workDir = Files.createTempDirectory("lumen-scan-").toFile()
        val cleanup = mutableListOf<String>()
        val serial = connection.serial
        var stalled = 0
        try {
            for (round in 1..MAX_BATCH_ROUNDS) {
                if (!connection.isAvailable()) break
                val count = pending.size
                val suffix = "${nonce}_$round"
                val list = "/data/local/tmp/lumen_targets_$suffix.txt"
                val script = "/data/local/tmp/lumen_scan_models_$suffix.sh"
                val tmp = "/data/local/tmp/lumen_apk_entries_$suffix.txt"
                cleanup.addAll(listOf(list, script, tmp, "$tmp.0", "$tmp.1", "$tmp.2", "$tmp.3"))
                val targets = File(workDir, "targets.txt").apply {
                    writeText(pending.values.joinToString("\n", postfix = "\n") { "${it.packageName}\t${it.baseApkPath}" })
                }
                val scan = File(workDir, "scan-models.sh").apply { writeText(deviceScript(list, tmp)) }
                var result = adb.push(serial, targets, list)
                if (result.ok) result = adb.push(serial, scan, script)
                if (result.ok) {
                    if (round > 1) pending.forEach { (name, pkg) -> states[name] = MutableAppScan(pkg) }
                    result = adb.execStreaming(listOf("-s", serial, "shell", "sh $script"), timeoutSec = 1_800) { line ->
                        val fields = line.split('\t')
                        val name = fields.getOrNull(1) ?: return@execStreaming
                        if (name !in pending) return@execStreaming
                        val app = states.getValue(name)
                        if (app.deviceDone) return@execStreaming
                        if (fields[0] == "D") {
                            app.deviceDone = true
                            if (app.apkPaths.isEmpty() && app.warnings.isEmpty()) {
                                app.warnings += "没有找到应用安装包"
                            }
                            if (app.warnings.isEmpty()) {
                                pending.remove(name)
                                submit(app)
                            }
                        } else {
                            app.collect(fields)
                        }
                    }
                }
                if (pending.isEmpty()) break
                stalled = if (pending.size == count) stalled + 1 else 0
                if (stalled >= MAX_ATTEMPTS || round == MAX_BATCH_ROUNDS) break
                if (!connection.retry(result.disconnected)) break
            }
        } finally {
            workDir.deleteRecursively()
            if (cleanup.isNotEmpty() && connection.isAvailable()) {
                adb.shell(serial, "rm -f " + cleanup.joinToString(" ", transform = ::shellQuote), timeoutSec = 30)
            }
        }
        pending.keys.forEach { name ->
            val app = states.getValue(name)
            if (!app.deviceDone) app.warnings += "未收到手机的扫描完成标记，请检查连接后重新扫描"
        }
        return pending.keys
    }

    private fun MutableAppScan.collect(fields: List<String>) {
        val path = fields.getOrNull(2)
        if (fields[0] == "F") {
            warnings += if (path == "no APK path returned") "没有找到应用安装包" else "无法读取安装包目录"
            return
        }
        if (path.isNullOrBlank()) return
        val size = fields.getOrNull(3)?.toLongOrNull()
        when (fields[0]) {
            "K" -> {
                apkPaths += path
                apkMeta[path] = size to fields.getOrNull(4)?.toLongOrNull()
            }
            "S" -> skippedResourceApks += path
            "A" -> {
                val entry = fields.getOrNull(4) ?: return
                apkPaths += path
                ModelDetector.fromApkEntry(path, entry, size)?.let(models::add)
            }
            "R" -> {
                val entry = fields.getOrNull(3) ?: return
                apkPaths += path
                ModelDetector.runtimeFromApkEntry(path, entry)?.let(runtimes::add)
            }
            "E" -> ModelDetector.externalModel(path, size)?.let(models::add)
            "C" -> configCandidates[path] = size
            "W" -> weakClues += WeakClue(
                kind = "directory-name",
                path = path,
                reason = "目录名称包含模型或意图关键词，但目录本身不能证明其中存在模型文件",
            )
        }
    }

    private data class MutableAppScan(
        val packageName: String,
        var versionCode: Long?,
        var uid: Long?,
        val isSystem: Boolean,
        var sharedUser: String? = null,
        var deviceDone: Boolean = false,
        var installer: String? = null,
        val apkPaths: LinkedHashSet<String> = linkedSetOf(),
        val apkMeta: LinkedHashMap<String, Pair<Long?, Long?>> = linkedMapOf(),
        val skippedResourceApks: LinkedHashSet<String> = linkedSetOf(),
        val permissions: LinkedHashSet<String> = linkedSetOf(),
        val models: MutableList<ModelArtifact> = mutableListOf(),
        val runtimes: MutableList<RuntimeArtifact> = mutableListOf(),
        val configCandidates: LinkedHashMap<String, Long?> = linkedMapOf(),
        val configs: MutableList<ConfigArtifact> = mutableListOf(),
        val weakClues: MutableList<WeakClue> = mutableListOf(),
        val background: MutableList<BackgroundCapability> = mutableListOf(),
        val warnings: MutableList<String> = mutableListOf(),
        val binaryEvidence: MutableList<BinaryEvidence> = mutableListOf(),
        var coverage: ScanCoverage? = null,
        var displayName: String? = null,
    ) {
        constructor(record: PackageRecord) : this(
            record.packageName,
            record.versionCode,
            record.uid,
            record.isSystem,
        )

        fun toImmutable(): AppScan = AppScan(
            packageName = packageName,
            versionCode = versionCode,
            uid = uid,
            isSystem = isSystem,
            sharedUser = sharedUser,
            installer = installer,
            apkPaths = apkPaths.toList(),
            permissions = permissions.sorted(),
            modelArtifacts = models.distinctBy { it.path },
            runtimeArtifacts = runtimes.distinctBy { it.path },
            configArtifacts = configs,
            weakClues = weakClues.distinctBy { it.path },
            backgroundCapabilities = background,
            warnings = warnings,
            binaryEvidence = binaryEvidence,
            coverage = coverage,
            displayName = displayName,
        )
    }

    private sealed class ApkAnalysisOutcome {
        data class Ok(
            val displayName: String?,
            val evidence: List<BinaryEvidence>,
            val models: List<ModelArtifact>,
            val bytes: Long,
            val files: Int,
            val fromCache: Boolean,
            val streamed: Boolean = false,
        ) : ApkAnalysisOutcome()

        data class Warning(val message: String) : ApkAnalysisOutcome()
    }

    /** Longest-Processing-Time-first task: pulls largest APKs first to eliminate tail latency. */
    private class PrioritizedTask(
        private val sizeBytes: Long,
        private val sequence: Long,
        private val action: () -> Unit,
    ) : Runnable, Comparable<PrioritizedTask> {
        override fun run() = action()

        override fun compareTo(other: PrioritizedTask): Int {
            val bySize = other.sizeBytes.compareTo(this.sizeBytes)
            return if (bySize != 0) bySize else this.sequence.compareTo(other.sequence)
        }
    }

    private fun readConfigCandidatesBatch(
        connection: ScanConnection,
        requests: List<Triple<MutableAppScan, String, Long?>>,
        nonce: String,
    ) {
        val serial = connection.serial
        val workDir = Files.createTempDirectory("lumen-cfg-").toFile()
        val remoteScript = "/data/local/tmp/lumen_cfg_$nonce.sh"
        val beginPrefix = "#LUMEN-CFG-BEGIN-$nonce\t"
        val endMarker = "#LUMEN-CFG-END-$nonce"
        val errPrefix = "#LUMEN-CFG-ERR-$nonce\t"

        val scriptText = buildString {
            appendLine("#!/system/bin/sh")
            requests.forEachIndexed { idx, (_, path, _) ->
                val quoted = shellQuote(path)
                appendLine("if [ -r $quoted ]; then")
                appendLine("  printf '#LUMEN-CFG-BEGIN-$nonce\\t%s\\n' $idx")
                appendLine("  head -c $MAX_CONFIG_BYTES -- $quoted 2>/dev/null")
                appendLine("  printf '\\n#LUMEN-CFG-END-$nonce\\n'")
                appendLine("else")
                appendLine("  printf '#LUMEN-CFG-ERR-$nonce\\t%s\\n' $idx")
                appendLine("fi")
            }
        }

        val handled = HashSet<Int>(requests.size)
        try {
            val localScript = File(workDir, "read-configs.sh").apply {
                writeText(scriptText)
                setExecutable(true)
            }
            for (attempt in 1..MAX_ATTEMPTS) {
                if (!connection.isAvailable()) break
                val push = adb.push(serial, localScript, remoteScript)
                if (!push.ok) {
                    if (attempt == MAX_ATTEMPTS || !connection.retry(push.disconnected)) break
                    continue
                }
                var activeIdx = -1
                val buffer = StringBuilder()
                val result = adb.execStreaming(
                    listOf("-s", serial, "shell", "sh $remoteScript"),
                    timeoutSec = 300,
                ) { line ->
                    when {
                        line.startsWith(beginPrefix) -> {
                            activeIdx = line.removePrefix(beginPrefix).trim().toIntOrNull() ?: -1
                            buffer.setLength(0)
                        }
                        line == endMarker -> {
                            val idx = activeIdx
                            activeIdx = -1
                            if (idx in requests.indices && handled.add(idx)) {
                                val (state, path, size) = requests[idx]
                                ConfigInspector.inspect(
                                    container = "external-storage",
                                    path = path,
                                    declaredSize = size,
                                    content = buffer.toString(),
                                )?.let(state.configs::add)
                            }
                            buffer.setLength(0)
                        }
                        line.startsWith(errPrefix) -> {
                            val idx = line.removePrefix(errPrefix).trim().toIntOrNull()
                            if (idx != null && idx in requests.indices && handled.add(idx)) {
                                val (state, path, _) = requests[idx]
                                state.warnings += "无法读取配置候选：$path"
                            }
                            activeIdx = -1
                            buffer.setLength(0)
                        }
                        activeIdx >= 0 -> {
                            if (buffer.isNotEmpty()) buffer.append('\n')
                            buffer.append(line)
                        }
                    }
                }
                if (handled.size == requests.size || attempt == MAX_ATTEMPTS) break
                if (!connection.retry(result.disconnected)) break
            }
        } finally {
            workDir.deleteRecursively()
            if (connection.isAvailable()) adb.shell(serial, "rm -f ${shellQuote(remoteScript)}", timeoutSec = 30)
        }

        requests.forEachIndexed { idx, (state, path, _) ->
            if (idx !in handled) state.warnings += "无法读取配置候选：$path"
        }
    }

    private fun deviceScript(remoteList: String, remoteTemp: String): String = """
        #!/system/bin/sh
        if ! command -v unzip >/dev/null 2>&1; then
          echo 'X\tmissing-unzip'
          exit 2
        fi
        file_size() {
          stat -c %s -- "${'$'}1" 2>/dev/null || wc -c 2>/dev/null < "${'$'}1" || echo 0
        }
        TAB=${'$'}(printf '\t')
        NL=${'$'}(printf '\n_'); NL="${'$'}{NL%_}"
        HAS_TIMEOUT=0
        command -v timeout >/dev/null 2>&1 && HAS_TIMEOUT=1
        PATTERN='\.mnn(\.weight)?$|\.gguf$|\.onnx$|\.ort$|\.tflite$|\.lite$|\.pte$|\.ptl$|\.task$|\.rknn$|\.tmfile$|\.pdmodel$|\.pdiparams$|\.param$|\.mindir$|\.nb$|(^|/)lib[^/]*(mnn|tflite|tensorflowlite|onnxruntime|ncnn|executorch|pytorch|qnn|snpe|openvino|llama|ggml)[^/]*\.so$|(^|/)MNN\.zip$'
        DEEP_WORTHY='\.(so|dylib|dex|js|json|jsbundle|txt|plist|bin|dat|cfg|conf|mnn|weight|gguf|ggml|safetensors|onnx|ort|tflite|lite|pte|ptl|task|rknn|tmfile|pdmodel|pdiparams|param|mindir|nb|dlc)$|assets/'

        run_find() {
          if [ "${'$'}HAS_TIMEOUT" -eq 1 ]; then
            timeout 4 find "${'$'}1" -maxdepth 5 \
              \( -type d \( \
                -name 'image_cache' -o -name 'img_cache' -o -name 'glide' -o -name 'fresco' \
                -o -name 'picasso' -o -name 'coil' -o -name 'webview' -o -name 'WebView' \
                -o -name 'http_cache' -o -name 'video_cache' -o -name 'exoplayer' \
                -o -name 'ad_cache' -o -name 'tlog' -o -name 'xlog' \
                -o -name 'image2' -o -name 'voice2' -o -name 'avatar' -o -name 'emoji' -o -name 'sns' \
              \) -prune \) \
              -o -print 2>/dev/null
          else
            find "${'$'}1" -maxdepth 5 \
              \( -type d \( \
                -name 'image_cache' -o -name 'img_cache' -o -name 'glide' -o -name 'fresco' \
                -o -name 'picasso' -o -name 'coil' -o -name 'webview' -o -name 'WebView' \
                -o -name 'http_cache' -o -name 'video_cache' -o -name 'exoplayer' \
                -o -name 'ad_cache' -o -name 'tlog' -o -name 'xlog' \
                -o -name 'image2' -o -name 'voice2' -o -name 'avatar' -o -name 'emoji' -o -name 'sns' \
              \) -prune \) \
              -o -print 2>/dev/null
          fi
        }

        scan_one() {
          pkg="${'$'}1"
          base_apk="${'$'}2"
          tmp="${'$'}3"
          found=0

          apks=""
          if [ -n "${'$'}base_apk" ] && [ -f "${'$'}base_apk" ]; then
            case "${'$'}base_apk" in
              */base.apk)
                dir="${'$'}{base_apk%/*}"
                for f in "${'$'}dir"/*.apk; do
                  [ -f "${'$'}f" ] && apks="${'$'}{apks}${'$'}{f}${'$'}{NL}"
                done
                ;;
              *)
                apks="${'$'}{base_apk}${'$'}{NL}"
                ;;
            esac
          fi
          if [ -z "${'$'}apks" ]; then
            apks=${'$'}(pm path "${'$'}pkg" 2>/dev/null | sed 's/^package://')
          fi

          old_ifs="${'$'}IFS"
          IFS="${'$'}NL"
          for apk in ${'$'}apks; do
            IFS="${'$'}old_ifs"
            [ -z "${'$'}apk" ] && continue
            found=1
            apk_meta=${'$'}(stat -c '%s	%Y' -- "${'$'}apk" 2>/dev/null || echo '')
            if [ -n "${'$'}apk_meta" ]; then
              printf 'K\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}apk" "${'$'}apk_meta"
            else
              printf 'K\t%s\t%s\n' "${'$'}pkg" "${'$'}apk"
            fi
            if ! unzip -l "${'$'}apk" > "${'$'}tmp" 2>/dev/null; then
              printf 'F\t%s\t%s\n' "${'$'}pkg" "cannot list APK: ${'$'}apk"
              continue
            fi
            case "${'$'}apk" in
              */base.apk) ;;
              *)
                if ! grep -Eiq "${'$'}DEEP_WORTHY" "${'$'}tmp" && ! grep -Eiq "${'$'}PATTERN" "${'$'}tmp"; then
                  printf 'S\t%s\t%s\n' "${'$'}pkg" "${'$'}apk"
                fi
                ;;
            esac
            grep -Ei "${'$'}PATTERN" "${'$'}tmp" | awk -v pkg="${'$'}pkg" -v apk="${'$'}apk" '
              NF >= 4 {
                size = ${'$'}1
                name = ${'$'}4
                lower = tolower(name)
                if (lower ~ /\.so$/ || lower ~ /mnn\.zip$/) {
                  printf "R\t%s\t%s\t%s\n", pkg, apk, name
                } else {
                  printf "A\t%s\t%s\t%s\t%s\n", pkg, apk, size, name
                }
              }
            '
          done
          IFS="${'$'}old_ifs"
          if [ "${'$'}found" -eq 0 ]; then
            printf 'F\t%s\t%s\n' "${'$'}pkg" "no APK path returned"
          fi

          data="/sdcard/Android/data/${'$'}pkg"
          if [ -d "${'$'}data" ]; then
            run_find "${'$'}data" | awk '
              BEGIN { ec=0; cc=0; wc=0 }
              {
                l = tolower(${'$'}0)
                if (ec < 300 && l ~ /\.(mnn(\.weight)?|gguf|onnx|ort|tflite|lite|pte|ptl|task|rknn|tmfile|pdmodel|pdiparams|param|mindir|nb)$/) {
                  ec++; printf "E\t%s\n", ${'$'}0
                } else if (cc < 100 && l ~ /(llm|model|mnn|qwen|rerank|userintent|prompt|embedding|intent).*\.(json|txt|cfg|conf|ini|properties)$/) {
                  cc++; printf "C\t%s\n", ${'$'}0
                }
                if (wc < 30 && l ~ /\/[^\/]*(mnn|llm|qwen|rerank|userintent)[^\/]*$/) {
                  wc++; printf "W\t%s\n", ${'$'}0
                }
                if (ec >= 300 && cc >= 100 && wc >= 30) exit
              }
            ' | while IFS="${'$'}TAB" read -r kind path; do
              case "${'$'}kind" in
                E) [ -f "${'$'}path" ] && printf 'E\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}path" "${'$'}(file_size "${'$'}path")" ;;
                C) [ -f "${'$'}path" ] && printf 'C\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}path" "${'$'}(file_size "${'$'}path")" ;;
                W) [ -d "${'$'}path" ] && printf 'W\t%s\t%s\n' "${'$'}pkg" "${'$'}path" ;;
              esac
            done
          fi
          printf 'D\t%s\n' "${'$'}pkg"
        }

        run_worker() {
          slot="${'$'}1"
          stride="${'$'}2"
          tmp="$remoteTemp.${'$'}slot"
          idx=0
          while IFS="${'$'}TAB" read -r pkg base_apk; do
            [ -z "${'$'}pkg" ] && continue
            if [ "${'$'}((idx % stride))" -eq "${'$'}slot" ]; then
              scan_one "${'$'}pkg" "${'$'}base_apk" "${'$'}tmp"
            fi
            idx=${'$'}((idx + 1))
          done < $remoteList
          rm -f "${'$'}tmp"
        }

        WORKERS=4
        w=0
        while [ "${'$'}w" -lt "${'$'}WORKERS" ]; do
          run_worker "${'$'}w" "${'$'}WORKERS" &
          w=${'$'}((w + 1))
        done
        wait
        echo '#DONE'
    """.trimIndent() + "\n"

    companion object {
        private const val MAX_ATTEMPTS = 3
        private const val MAX_BATCH_ROUNDS = 12
        private const val MAX_CONFIG_BYTES = 2L * 1024 * 1024
        private const val MAX_CONFIG_READS = 200

        private val BACKGROUND_PERMISSIONS = linkedMapOf(
            "android.permission.WAKE_LOCK" to "可获取唤醒锁",
            "android.permission.RECEIVE_BOOT_COMPLETED" to "可接收开机广播",
            "android.permission.FOREGROUND_SERVICE" to "可运行前台服务",
            "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" to "可请求忽略电池优化",
            "android.permission.SCHEDULE_EXACT_ALARM" to "可调度精确定时任务",
            "android.permission.USE_EXACT_ALARM" to "可调度精确定时任务",
            "android.permission.FOREGROUND_SERVICE_DATA_SYNC" to "可运行数据同步前台服务",
        )
    }
}
