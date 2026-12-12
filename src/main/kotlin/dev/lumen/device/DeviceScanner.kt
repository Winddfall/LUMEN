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
import dev.lumen.model.ApkLabel
import dev.lumen.model.ConfigInspector
import dev.lumen.model.ModelDetector
import dev.lumen.risk.CapabilityAssessor
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore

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

class DeviceScanner(private val adb: Adb) {
    fun canReadApkEntries(serial: String): Boolean =
        adb.shell(serial, "command -v unzip", timeoutSec = 15)
            .output
            .lineSequence()
            .any { it.trim().endsWith("/unzip") }

    fun listPackages(serial: String): List<PackageRecord> {
        val modern = adb.shell(
            serial,
            "pm list packages -f -U --show-versioncode",
            timeoutSec = 120,
        )
        PackageInventory.parse(modern.output)
            .takeIf { it.isNotEmpty() }
            ?.let { return it }

        val fallback = adb.shell(serial, "pm list packages -f", timeoutSec = 120)
        PackageInventory.parse(fallback.output)
            .takeIf { it.isNotEmpty() }
            ?.let { return it }

        throw LumenDeviceException(
            "无法读取应用清单（modern exit ${modern.code}, fallback exit ${fallback.code}）",
            (modern.output + "\n" + fallback.output).trim()
                .ifBlank { "运行 lumen doctor 检查设备状态。" },
        )
    }

    fun scan(
        device: DeviceInfo,
        packages: List<PackageRecord>,
        includeSensitive: Boolean,
        onProgress: (ScanProgress) -> Unit = {},
    ): DeviceScanResult {
        if (packages.isEmpty()) {
            return DeviceScanResult(emptyList(), emptySet(), emptySet(), listOf("没有符合条件的应用"))
        }

        val dump = adb.shell(device.serial, "dumpsys package", timeoutSec = 600)
        val metadata = if (dump.ok) DumpsysParser.parse(dump.output) else emptyMap()
        val warnings = mutableListOf<String>()
        if (!dump.ok) warnings += "dumpsys package 读取失败，权限和后台能力信息可能缺失"

        val workDir = Files.createTempDirectory("lumen-scan-").toFile()
        val nonce = System.nanoTime().toString()
        val remoteList = "/data/local/tmp/lumen_targets_$nonce.txt"
        val remoteScript = "/data/local/tmp/lumen_scan_models_$nonce.sh"
        val remoteTemp = "/data/local/tmp/lumen_apk_entries_$nonce.txt"

        val targets = File(workDir, "targets.txt").apply {
            writeText(packages.joinToString("\n", postfix = "\n") { it.packageName })
        }
        val script = File(workDir, "scan-models.sh").apply {
            writeText(deviceScript(remoteList, remoteTemp))
            setExecutable(true)
        }

        val pushedList = adb.push(device.serial, targets, remoteList)
        val pushedScript = adb.push(device.serial, script, remoteScript)
        if (!pushedList.ok || !pushedScript.ok) {
            throw LumenDeviceException(
                "无法把只读扫描脚本推送到设备",
                "检查 /data/local/tmp 是否可写，或重新插拔 USB。",
            )
        }

        val mutable = packages.associate { it.packageName to MutableAppScan(it) }.toMutableMap()
        val completed = linkedSetOf<String>()
        val failed = linkedSetOf<String>()
        var done = 0

        try {
            val execution = adb.execStreaming(
                listOf("-s", device.serial, "shell", "sh $remoteScript"),
                timeoutSec = 1_800,
            ) { line ->
                when {
                    line.startsWith("K\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 3) mutable[parts[1]]?.apkPaths?.add(parts[2])
                    }
                    line.startsWith("A\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 5) {
                            val app = mutable[parts[1]] ?: return@execStreaming
                            app.apkPaths += parts[2]
                            ModelDetector.fromApkEntry(
                                apkPath = parts[2],
                                entryPath = parts[4],
                                sizeBytes = parts[3].toLongOrNull(),
                            )?.let(app.models::add)
                        }
                    }
                    line.startsWith("R\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 4) {
                            val app = mutable[parts[1]] ?: return@execStreaming
                            app.apkPaths += parts[2]
                            ModelDetector.runtimeFromApkEntry(parts[2], parts[3])?.let(app.runtimes::add)
                        }
                    }
                    line.startsWith("E\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 4) {
                            val app = mutable[parts[1]] ?: return@execStreaming
                            ModelDetector.externalModel(parts[2], parts[3].toLongOrNull())
                                ?.let(app.models::add)
                        }
                    }
                    line.startsWith("C\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 3) {
                            val app = mutable[parts[1]] ?: return@execStreaming
                            app.configCandidates[parts[2]] = parts.getOrNull(3)?.toLongOrNull()
                        }
                    }
                    line.startsWith("W\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 3) {
                            mutable[parts[1]]?.weakClues?.add(
                                WeakClue(
                                    kind = "directory-name",
                                    path = parts[2],
                                    reason = "目录名称包含模型或意图关键词，但目录本身不能证明其中存在模型文件",
                                )
                            )
                        }
                    }
                    line.startsWith("F\t") -> {
                        val parts = line.split('\t')
                        if (parts.size >= 2) {
                            val app = mutable[parts[1]]
                            if (app != null) {
                                app.warnings += parts.getOrNull(2) ?: "设备端扫描失败"
                                failed += parts[1]
                            }
                        }
                    }
                    line.startsWith("D\t") -> {
                        val pkg = line.split('\t').getOrNull(1) ?: return@execStreaming
                        completed += pkg
                        done++
                        onProgress(ScanProgress(done, packages.size, pkg))
                    }
                }
            }
            if (!execution.ok) {
                warnings += "设备端扫描提前结束（exit ${execution.code}${if (execution.timedOut) ", timeout" else ""}）"
            }
        } finally {
            workDir.deleteRecursively()
            adb.shell(
                device.serial,
                "rm -f ${shellQuote(remoteList)} ${shellQuote(remoteScript)} ${shellQuote(remoteTemp)}",
                timeoutSec = 30,
            )
        }

        val missing = packages.map { it.packageName }.toSet() - completed
        failed += missing
        packages.filter { it.packageName in missing }.forEach { pkg ->
            mutable[pkg.packageName]?.warnings?.add("设备端没有返回扫描完成标记")
        }

        var configReads = 0
        for ((packageName, state) in mutable) {
            val configs = mutableListOf<ConfigArtifact>()
            for ((path, size) in state.configCandidates) {
                if (configReads >= MAX_CONFIG_READS || (size ?: 0L) > MAX_CONFIG_BYTES) continue
                configReads++
                val content = adb.shell(
                    device.serial,
                    "head -c $MAX_CONFIG_BYTES -- ${shellQuote(path)}",
                    timeoutSec = 30,
                )
                if (!content.ok) {
                    state.warnings += "无法读取配置候选：$path"
                    continue
                }
                ConfigInspector.inspect(
                    container = "external-storage",
                    path = path,
                    declaredSize = size,
                    content = content.output,
                    includeSensitive = includeSensitive,
                )?.let(configs::add)
            }

            val meta = metadata[packageName]
            val manifestPermissions = meta?.permissions.orEmpty()
            val background = manifestPermissions
                .filter { it in BACKGROUND_PERMISSIONS }
                .map { BackgroundCapability(BACKGROUND_PERMISSIONS.getValue(it), it) }

            state.configs += configs
            state.background += background
            state.permissions += manifestPermissions
            state.installer = meta?.installer
            state.sharedUser = meta?.sharedUser
            if (state.versionCode == null) state.versionCode = meta?.versionCode
            if (state.uid == null) state.uid = meta?.appId?.toLongOrNull()
        }

        // Every scan reads APK contents; the name-only pass only collects candidates on the device.
        deepScanApks(device, mutable.values.filter { it.packageName in completed }, includeSensitive, warnings, onProgress)

        val apps = mutable.values
            .map(MutableAppScan::toImmutable)
            .map { app ->
                if (app.binaryEvidence.isEmpty() && app.coverage == null) app
                else app.copy(verdict = CapabilityAssessor.assess(app))
            }
            .filter { app ->
                app.modelArtifacts.isNotEmpty() ||
                    app.runtimeArtifacts.isNotEmpty() ||
                    app.configArtifacts.isNotEmpty() ||
                    app.weakClues.isNotEmpty() ||
                    app.warnings.isNotEmpty()
            }
            .sortedWith(
                compareByDescending<AppScan> { it.modelArtifacts.isNotEmpty() || it.configArtifacts.any(ConfigArtifact::embeddedModel) }
                    .thenBy { it.packageName }
            )

        if (configReads >= MAX_CONFIG_READS) {
            warnings += "配置读取达到上限 $MAX_CONFIG_READS，部分线索未检查"
        }
        return DeviceScanResult(apps, completed, failed, warnings)
    }

    private data class MutableAppScan(
        val packageName: String,
        var versionCode: Long?,
        var uid: Long?,
        val isSystem: Boolean,
        var sharedUser: String? = null,
        var installer: String? = null,
        val apkPaths: LinkedHashSet<String> = linkedSetOf(),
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
            val label: String,
            val localName: String,
            val displayName: String?,
            val findings: ApkContentAnalyzer.Findings,
        ) : ApkAnalysisOutcome()

        data class Warning(val message: String) : ApkAnalysisOutcome()
    }

    private fun deepScanApks(
        device: DeviceInfo,
        states: List<MutableAppScan>,
        includeSensitive: Boolean,
        warnings: MutableList<String>,
        onProgress: (ScanProgress) -> Unit,
    ) {
        val pullDir = Files.createTempDirectory("lumen-apk-").toFile()
        val totalApks = states.sumOf { it.apkPaths.size }
        val workers = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        val parallelEntries = totalApks <= 1
        val maxInFlight = (workers + 2).coerceAtLeast(2)
        val inFlightSlots = Semaphore(maxInFlight)

        val puller = Executors.newSingleThreadExecutor()
        val analyzer = Executors.newFixedThreadPool(workers)
        try {
            val stateJobs = states.map { state ->
                val futures = state.apkPaths.mapIndexed { apkIndex, remote ->
                    val local = File(pullDir, "${state.packageName}-$apkIndex.apk")
                    val resultFuture = CompletableFuture<ApkAnalysisOutcome>()
                    puller.submit {
                        try {
                            inFlightSlots.acquire()
                        } catch (error: InterruptedException) {
                            Thread.currentThread().interrupt()
                            resultFuture.completeExceptionally(error)
                            return@submit
                        }
                        val downloaded = try {
                            adb.pull(device.serial, remote, local).ok && local.isFile
                        } catch (error: Throwable) {
                            local.delete()
                            inFlightSlots.release()
                            resultFuture.complete(
                                ApkAnalysisOutcome.Warning(
                                    "深度扫描无法拉取 APK：$remote（${error.message ?: error::class.simpleName}）"
                                )
                            )
                            return@submit
                        }
                        if (!downloaded) {
                            local.delete()
                            inFlightSlots.release()
                            resultFuture.complete(ApkAnalysisOutcome.Warning("深度扫描无法拉取 APK：$remote"))
                            return@submit
                        }
                        try {
                            analyzer.submit {
                                try {
                                    val displayName = ApkLabel.read(local)
                                    val findings = ApkContentAnalyzer.inspect(
                                        local,
                                        includeSensitive,
                                        parallelEntries = parallelEntries,
                                    )
                                    resultFuture.complete(
                                        ApkAnalysisOutcome.Ok(
                                            label = remote.substringAfterLast('/'),
                                            localName = local.name,
                                            displayName = displayName,
                                            findings = findings,
                                        )
                                    )
                                } catch (error: Exception) {
                                    resultFuture.complete(
                                        ApkAnalysisOutcome.Warning(
                                            "深度扫描分析失败：$remote（${error.message ?: error::class.simpleName}）"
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
                            resultFuture.completeExceptionally(error)
                        }
                    }
                    resultFuture
                }
                state to futures
            }

            stateJobs.forEachIndexed { index, (state, futures) ->
                var bytes = 0L
                var files = 0
                var pulled = 0
                for (future in futures) {
                    val outcome = try {
                        future.get()
                    } catch (error: ExecutionException) {
                        throw error.cause ?: error
                    }
                    when (outcome) {
                        is ApkAnalysisOutcome.Warning -> state.warnings += outcome.message
                        is ApkAnalysisOutcome.Ok -> {
                            if (state.displayName == null) state.displayName = outcome.displayName
                            state.binaryEvidence += outcome.findings.evidence.map {
                                it.copy(path = it.path.replaceFirst(outcome.localName, outcome.label))
                            }
                            state.models += outcome.findings.models
                            bytes += outcome.findings.bytes
                            files += outcome.findings.files
                            pulled++
                        }
                    }
                }
                if (pulled > 0) {
                    state.coverage = ScanCoverage(
                        binariesScanned = files,
                        binaryBytes = bytes,
                        notes = listOf("深度扫描：已拉取 $pulled 个 APK 并分析 dex、原生库和资源内容；未读取 /data/data 私有目录"),
                    )
                }
                onProgress(ScanProgress(index + 1, states.size, state.packageName, phase = "deep"))
            }
        } finally {
            puller.shutdownNow()
            analyzer.shutdownNow()
            pullDir.deleteRecursively()
        }
        if (states.isNotEmpty()) warnings += "深度扫描只分析 APK 内容，不能证明运行时下发的权重是否存在"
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
        PATTERN='\.mnn(\.weight)?$|\.gguf$|\.onnx$|\.ort$|\.tflite$|\.lite$|\.pte$|\.ptl$|\.task$|\.rknn$|\.tmfile$|\.pdmodel$|\.pdiparams$|\.param$|\.mindir$|\.nb$|(^|/)lib[^/]*(mnn|tflite|tensorflowlite|onnxruntime|ncnn|executorch|pytorch|qnn|snpe|openvino|llama|ggml)[^/]*\.so$|(^|/)MNN\.zip$'
        while IFS= read -r pkg; do
          [ -z "${'$'}pkg" ] && continue
          found=0
          for apk in ${'$'}(pm path "${'$'}pkg" 2>/dev/null | sed 's/^package://'); do
            found=1
            printf 'K\t%s\t%s\n' "${'$'}pkg" "${'$'}apk"
            if ! unzip -l "${'$'}apk" > "$remoteTemp" 2>/dev/null; then
              printf 'F\t%s\t%s\n' "${'$'}pkg" "cannot list APK: ${'$'}apk"
              continue
            fi
            grep -Ei "${'$'}PATTERN" "$remoteTemp" | while IFS= read -r line; do
              name=${'$'}(echo "${'$'}line" | awk '{print ${'$'}4}')
              size=${'$'}(echo "${'$'}line" | awk '{print ${'$'}1}')
              [ -z "${'$'}name" ] && continue
              case "${'$'}name" in
                *.so|*MNN.zip|*mnn.zip)
                  printf 'R\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}apk" "${'$'}name"
                  ;;
                *)
                  printf 'A\t%s\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}apk" "${'$'}size" "${'$'}name"
                  ;;
              esac
            done
          done
          if [ "${'$'}found" -eq 0 ]; then
            printf 'F\t%s\t%s\n' "${'$'}pkg" "no APK path returned"
          fi

          data="/sdcard/Android/data/${'$'}pkg"
          if [ -d "${'$'}data" ]; then
            find "${'$'}data" -type f 2>/dev/null \
              | grep -Ei '\.(mnn(\.weight)?|gguf|onnx|ort|tflite|lite|pte|ptl|task|rknn|tmfile|pdmodel|pdiparams|param|mindir|nb)$' \
              | head -300 | while IFS= read -r file; do
                size=${'$'}(file_size "${'$'}file")
                printf 'E\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}file" "${'$'}size"
              done

            find "${'$'}data" -type f 2>/dev/null \
              | grep -Ei '(llm|model|mnn|qwen|rerank|userintent|prompt|embedding|intent).*(\.json|\.txt|\.cfg|\.conf|\.ini|\.properties)$' \
              | head -100 | while IFS= read -r file; do
                size=${'$'}(file_size "${'$'}file")
                printf 'C\t%s\t%s\t%s\n' "${'$'}pkg" "${'$'}file" "${'$'}size"
              done

            find "${'$'}data" -type d 2>/dev/null \
              | grep -Ei '/[^/]*(mnn|llm|qwen|rerank|userintent)[^/]*$' \
              | head -30 | while IFS= read -r dir; do
                printf 'W\t%s\t%s\n' "${'$'}pkg" "${'$'}dir"
              done
          fi
          printf 'D\t%s\n' "${'$'}pkg"
        done < $remoteList
        echo '#DONE'
    """.trimIndent() + "\n"

    companion object {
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
