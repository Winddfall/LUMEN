package dev.lumen.ios

import dev.lumen.AppScan
import dev.lumen.BinaryEvidence
import dev.lumen.ConfigArtifact
import dev.lumen.ScanCoverage
import dev.lumen.risk.CapabilityAssessor
import dev.lumen.DeviceInfo
import dev.lumen.ModelArtifact
import dev.lumen.PackageRecord
import dev.lumen.RuntimeArtifact
import dev.lumen.WeakClue
import dev.lumen.adb.shellQuote
import dev.lumen.model.ConfigInspector
import dev.lumen.model.ModelDetector

data class IosScanProgress(
    val completed: Int,
    val total: Int,
    val packageName: String? = null,
)

data class IosScanResult(
    val device: DeviceInfo,
    val packages: List<PackageRecord>,
    val apps: List<AppScan>,
    val completedPackages: Set<String>,
    val failedPackages: Set<String>,
    val warnings: List<String>,
    val skippedSystemCount: Int = 0,
    val thirdPartyOnly: Boolean = false,
)

internal fun isAppleSystemIdentifier(identifier: String): Boolean {
    val lower = identifier.lowercase()
    return lower.startsWith("com.apple.") || lower.startsWith("group.com.apple.")
}

class IosScanner(private val ssh: IosRemote) {
    fun inspectDevice(): DeviceInfo {
        val result = ssh.exec(
            """
            PLUTIL=${'$'}(command -v plutil)
            plist_value() {
              value=${'$'}("${'$'}PLUTIL" -extract "${'$'}1" raw -o - "${'$'}2" 2>/dev/null | head -1)
              if [ -z "${'$'}value" ]; then
                value=${'$'}("${'$'}PLUTIL" -key "${'$'}1" "${'$'}2" 2>/dev/null | head -1)
              fi
              if [ -z "${'$'}value" ]; then
                value=${'$'}("${'$'}PLUTIL" -show "${'$'}2" 2>/dev/null \
                  | sed -n 's/.*'"${'$'}1"' *= *"\([^"]*\)".*/\1/p' | head -1)
              fi
              printf '%s' "${'$'}value"
            }
            if [ -n "${'$'}PLUTIL" ] && [ -x "${'$'}PLUTIL" ]; then printf 'PLUTIL\tready\n'; fi
            printf 'VERSION\t%s\n' "$(plist_value ProductVersion /System/Library/CoreServices/SystemVersion.plist)"
            printf 'BUILD\t%s\n' "$(plist_value ProductBuildVersion /System/Library/CoreServices/SystemVersion.plist)"
            printf 'MODEL\t%s\n' "$(uname -m 2>/dev/null)"
            printf 'ARCH\t%s\n' "arm64"
            printf 'UID\t%s\n' "$(id -u 2>/dev/null)"
            if [ -d /var/mobile/Containers/Data/Application ] && [ -r /var/mobile/Containers/Data/Application ]; then
              printf 'DATA\treadable\n'
            fi
            """.trimIndent() + "\n",
            timeoutSec = 30,
        )
        if (!result.ok) {
            throw IosSshException(
                "无法通过 SSH 读取 iOS 设备信息",
                sshFailureHint(result.output),
            )
        }
        val values = result.output.lineSequence()
            .mapNotNull { line ->
                val parts = line.split('\t', limit = 2)
                if (parts.size == 2) parts[0] to parts[1].trim() else null
            }
            .toMap()
        val version = values["VERSION"].orEmpty()
        val build = values["BUILD"].orEmpty()
        val product = values["MODEL"].orEmpty()
        val arch = values["ARCH"].orEmpty()
        val uid = values["UID"].orEmpty()
        if (values["PLUTIL"] != "ready") {
            throw IosSshException(
                "iOS 设备缺少 plutil",
                "确认连接的是越狱后的 iPad，并检查 /usr/bin/plutil。",
            )
        }
        if (uid != "0") {
            throw IosSshException(
                "iOS SSH 用户不是 root（uid=$uid）",
                "请连接越狱设备的 root SSH 账户；LUMEN iOS 深度扫描需要访问其他应用的 Data 容器。",
            )
        }
        if (values["DATA"] != "readable") {
            throw IosSshException(
                "root 仍无法读取应用数据根目录",
                "确认设备已越狱、已解锁，并检查 Data Protection 或 SSH 用户权限。",
            )
        }
        return DeviceInfo(
            serial = "ios-${ssh.targetLabel}",
            state = "device",
            manufacturer = "Apple",
            brand = "Apple",
            model = product.ifBlank { "iPad" },
            product = "iOS/iPadOS",
            androidRelease = version,
            sdk = build,
            fingerprint = "jailbroken-over-ssh",
            abi = arch,
            platform = "iOS",
        )
    }

    fun scan(
        packageName: String? = null,
        includeSystem: Boolean = false,
        progress: (String) -> Unit = {},
        onProgress: (IosScanProgress) -> Unit = {},
    ): IosScanResult {
        val device = inspectDevice()
        val thirdPartyOnly = !includeSystem && packageName == null
        val execution = ssh.exec(scanScript(includeSystem = !thirdPartyOnly), timeoutSec = 1_800)
        if (!execution.ok) {
            throw IosSshException(
                "iOS 深度扫描失败（ssh exit ${execution.code}${if (execution.timedOut) ", timeout" else ""}）",
                sshFailureHint(execution.output),
            )
        }

        val mutableApps = linkedMapOf<String, MutableIosApp>()
        val warnings = mutableListOf<String>()
        var done = false

        execution.output.lineSequence().forEach { line ->
            if (line == "#DONE") {
                done = true
                return@forEach
            }
            val parts = line.split('\t')
            when (parts.firstOrNull()) {
                "A" -> {
                    if (parts.size >= 5) {
                        val id = parts[1]
                        if (id.isBlank()) return@forEach
                        val app = mutableApps.getOrPut(id) { MutableIosApp(id) }
                        app.versionCode = parts[2].toLongOrNull()
                        app.isSystem = parts[3] == "yes"
                        app.bundlePaths += parts[4]
                        if (parts.size >= 6 && parts[5].isNotBlank()) app.displayName = parts[5]
                    }
                }
                "D", "G" -> {
                    if (parts.size >= 3) {
                        val id = parts[1]
                        if (id.isBlank()) return@forEach
                        val app = mutableApps.getOrPut(id) { MutableIosApp(id) }
                        if (parts[0] == "G") app.isGroup = true
                        if (isAppleSystemIdentifier(id)) app.isSystem = true
                        app.dataPaths += parts[2]
                    }
                }
                "M" -> if (parts.size >= 5) {
                    mutableApps[parts[1]]?.models?.add(
                        ModelDetector.sourcedModel(
                            container = parts[2],
                            path = parts[4],
                            sizeBytes = parts[3].toLongOrNull()?.takeIf { it > 0 },
                        ) ?: return@forEach
                    )
                }
                "R" -> if (parts.size >= 4) {
                    mutableApps[parts[1]]?.runtimes?.add(
                        ModelDetector.runtimeFromPath(parts[2], parts[3])
                            ?: return@forEach
                    )
                }
                "C" -> if (parts.size >= 5) {
                    mutableApps[parts[1]]?.configCandidates?.put(parts[4], parts[3].toLongOrNull())
                }
                "W" -> if (parts.size >= 4) {
                    mutableApps[parts[1]]?.weakClues?.add(
                        WeakClue(
                            kind = "ios-model-directory",
                            path = parts[3],
                            reason = "模型或意图目录存在，但目录本身不能证明其中已有完整权重",
                        )
                    )
                }
                "X" -> warnings += "设备脚本错误：${parts.getOrNull(1) ?: "unknown"}"
            }
        }
        if (!done) warnings += "iOS 设备脚本没有返回 #DONE，结果可能不完整"

        mergeSatellites(mutableApps, targeted = packageName != null)
        val nonMerged = mutableApps.values.filter { !it.mergedInto }
        val skippedSystemCount = if (thirdPartyOnly) nonMerged.count { it.isSystem } else 0
        val filtered = nonMerged.filter { app ->
            (!thirdPartyOnly || !app.isSystem) &&
                (packageName == null || app.identifier == packageName)
        }
        onProgress(IosScanProgress(completed = 0, total = filtered.size))
        var configReads = 0
        filtered.forEachIndexed { index, app ->
            for ((path, size) in app.configCandidates) {
                if (configReads >= MAX_CONFIG_READS || (size ?: 0L) > MAX_CONFIG_BYTES) continue
                configReads++
                val result = ssh.exec(
                    if (path.lowercase().endsWith(".plist")) {
                        "plutil -show ${shellQuote(path)} 2>/dev/null | head -c $MAX_CONFIG_BYTES\n"
                    } else {
                        "head -c $MAX_CONFIG_BYTES ${shellQuote(path)}\n"
                    },
                    timeoutSec = 30,
                )
                if (!result.ok) {
                    app.warnings += "无法读取配置候选：$path"
                    continue
                }
                ConfigInspector.inspect(
                    container = "IOS_CONTAINER",
                    path = path,
                    declaredSize = size,
                    content = result.output,
                )?.let(app.configs::add)
            }

            val roots = app.bundlePaths.map { IosDeepScanner.Root("BUNDLE", it) } +
                app.dataPaths.map { IosDeepScanner.Root(app.containerLabels[it] ?: "DATA", it) }
            if (roots.isNotEmpty()) {
                progress("深度扫描 ${app.identifier}（${roots.size} 个容器）")
                val deepResult = IosDeepScanner(ssh).scan(roots) { progress("  $it") }
                app.binaryEvidence += deepResult.binaryEvidence
                app.models += deepResult.models
                app.runtimes += deepResult.runtimes
                app.configs += deepResult.configs.filter { config -> app.configs.none { it.path == config.path } }
                app.weakClues += deepResult.weakClues
                app.warnings += deepResult.warnings
                app.coverage = deepResult.coverage
            }
            onProgress(IosScanProgress(completed = index + 1, total = filtered.size, packageName = app.identifier))
        }

        val packages = filtered.map { app ->
            PackageRecord(
                packageName = app.identifier,
                baseApkPath = app.bundlePaths.firstOrNull() ?: app.dataPaths.firstOrNull().orEmpty(),
                versionCode = app.versionCode,
                uid = null,
                isSystem = app.isSystem,
            )
        }
        val appScans = filtered
            .map(MutableIosApp::toImmutable)
            .filter {
                it.modelArtifacts.isNotEmpty() ||
                    it.runtimeArtifacts.isNotEmpty() ||
                    it.configArtifacts.isNotEmpty() ||
                    it.weakClues.isNotEmpty() ||
                    it.binaryEvidence.isNotEmpty() ||
                    it.warnings.isNotEmpty() ||
                    packageName != null
            }
            .sortedWith(
                compareByDescending<AppScan> { it.hasLlmEvidence }
                    .thenByDescending { it.modelArtifacts.size }
                    .thenBy { it.packageName }
            )

        if (thirdPartyOnly && skippedSystemCount > 0) {
            warnings += "仅扫第三方应用（跳过 $skippedSystemCount 个系统项），全机请加 --all"
        }
        if (configReads >= MAX_CONFIG_READS) {
            warnings += "配置读取达到上限 $MAX_CONFIG_READS，部分线索未检查"
        }
        if (filtered.isEmpty()) warnings += "没有找到符合条件的 iOS 应用容器"

        return IosScanResult(
            device = device,
            packages = packages,
            apps = appScans,
            completedPackages = filtered.mapTo(linkedSetOf()) { it.identifier },
            failedPackages = emptySet(),
            warnings = warnings,
            skippedSystemCount = skippedSystemCount,
            thirdPartyOnly = thirdPartyOnly,
        )
    }

    private data class MutableIosApp(
        val identifier: String,
        var versionCode: Long? = null,
        var displayName: String? = null,
        var isSystem: Boolean = false,
        var isGroup: Boolean = false,
        val bundlePaths: LinkedHashSet<String> = linkedSetOf(),
        val dataPaths: LinkedHashSet<String> = linkedSetOf(),
        val models: MutableList<ModelArtifact> = mutableListOf(),
        val runtimes: MutableList<RuntimeArtifact> = mutableListOf(),
        val configCandidates: LinkedHashMap<String, Long?> = linkedMapOf(),
        val configs: MutableList<ConfigArtifact> = mutableListOf(),
        val weakClues: MutableList<WeakClue> = mutableListOf(),
        val warnings: MutableList<String> = mutableListOf(),
        val binaryEvidence: MutableList<BinaryEvidence> = mutableListOf(),
        val containerLabels: MutableMap<String, String> = mutableMapOf(),
        var coverage: ScanCoverage? = null,
        var mergedInto: Boolean = false,
    ) {
        fun toImmutable(): AppScan = AppScan(
            packageName = identifier,
            versionCode = versionCode,
            uid = null,
            isSystem = isSystem,
            sharedUser = null,
            installer = when {
                isGroup -> "iOS App Group"
                bundlePaths.isNotEmpty() -> "iOS App Bundle"
                else -> "iOS Data Container"
            },
            apkPaths = (bundlePaths + dataPaths).toList(),
            permissions = emptyList(),
            modelArtifacts = models.distinctBy { it.path },
            runtimeArtifacts = runtimes.distinctBy { it.path },
            configArtifacts = configs,
            weakClues = weakClues.distinctBy { it.path },
            backgroundCapabilities = emptyList(),
            warnings = warnings,
            binaryEvidence = binaryEvidence,
            coverage = coverage,
            displayName = displayName,
        ).let { it.copy(verdict = CapabilityAssessor.assess(it)) }
    }

    /**
     * Folds app extensions (`<parent>.<ext>`) into their parent, and — for targeted
     * scans — App Groups whose identifier shares the parent's vendor prefix.
     * iOS keeps extension and group data outside the main Data container, so a
     * model downloaded by a widget or shared via a group would otherwise be missed.
     */
    private fun mergeSatellites(apps: MutableMap<String, MutableIosApp>, targeted: Boolean) {
        val parents = apps.values.filter { it.bundlePaths.isNotEmpty() || !it.isGroup }
        for (candidate in apps.values.toList()) {
            val parent = when {
                candidate.isGroup -> if (targeted) groupOwner(candidate.identifier, parents) else null
                else -> parents.filter { it !== candidate && candidate.identifier.startsWith(it.identifier + ".") }
                    .maxByOrNull { it.identifier.length }
            } ?: continue
            val label = if (candidate.isGroup) "APP_GROUP" else "EXTENSION"
            candidate.dataPaths.forEach { path ->
                parent.dataPaths += path
                parent.containerLabels[path] = label
            }
            candidate.bundlePaths.forEach { parent.bundlePaths += it }
            parent.models += candidate.models
            parent.runtimes += candidate.runtimes
            parent.weakClues += candidate.weakClues
            parent.configCandidates.putAll(candidate.configCandidates)
            parent.warnings += "已合并${if (candidate.isGroup) " App Group" else "扩展"}容器：${candidate.identifier}"
            candidate.mergedInto = true
        }
    }

    private fun groupOwner(groupId: String, parents: List<MutableIosApp>): MutableIosApp? {
        val bare = groupId.removePrefix("group.").lowercase()
        parents.firstOrNull { bare == it.identifier.lowercase() || bare.startsWith(it.identifier.lowercase() + ".") }
            ?.let { return it }
        // Vendor prefix such as com.taobao: only when exactly one installed app shares it.
        val vendor = bare.split('.').take(2).joinToString(".")
        if (vendor.count { it == '.' } < 1) return null
        return parents.filter { it.identifier.lowercase().startsWith("$vendor.") }.singleOrNull()
    }

    internal fun scanScriptForTesting(includeSystem: Boolean = false): String = scanScript(includeSystem)

    private fun scanScript(includeSystem: Boolean = false): String = """
        #!/bin/sh
        INCLUDE_SYSTEM=${if (includeSystem) "1" else "0"}
        PLUTIL=${'$'}(command -v plutil)
        if [ -z "${'$'}PLUTIL" ] || [ ! -x "${'$'}PLUTIL" ]; then
          printf 'X\tmissing-plutil\n'
          exit 2
        fi

        plist_value() {
          value=${'$'}("${'$'}PLUTIL" -extract "${'$'}1" raw -o - "${'$'}2" 2>/dev/null | head -1)
          if [ -z "${'$'}value" ]; then
            value=${'$'}("${'$'}PLUTIL" -key "${'$'}1" "${'$'}2" 2>/dev/null | head -1)
          fi
          if [ -z "${'$'}value" ]; then
            value=${'$'}("${'$'}PLUTIL" -show "${'$'}2" 2>/dev/null \
              | sed -n 's/.*'"${'$'}1"' *= *"\([^"]*\)".*/\1/p' | head -1)
          fi
          printf '%s' "${'$'}value"
        }

        scan_root() {
          ident="${'$'}1"
          container="${'$'}2"
          root="${'$'}3"
          TAB=${'$'}(printf '\t')
          find "${'$'}root" \( -type d \( -name '*.mlmodelc' -o -name '*.mlpackage' \) -prune -exec printf 'D\t%s\n' {} + \) \
            -o \( -type d -exec printf 'W\t%s\n' {} + \) \
            -o \( -type f -exec printf 'F\t%s\n' {} + \) 2>/dev/null \
          | awk -v ident="${'$'}ident" -v container="${'$'}container" '
            BEGIN { m=0; ml=0; r=0; c=0; w=0 }
            {
              tab = index($0, "\t")
              if (tab == 0) next
              kind = substr($0, 1, tab - 1)
              path = substr($0, tab + 1)
              low = tolower(path)
              if (kind == "D") {
                if (ml < 100) { ml++; printf "M\t%s\t%s\t0\t%s\n", ident, container, path }
              } else if (kind == "W") {
                if (w < 100 && low ~ /\/(mnn|llm|qwen|rerank|userintent|tbintents)[^\/]*$/) {
                  w++; printf "W\t%s\t%s\t%s\n", ident, container, path
                }
              } else if (kind == "F") {
                if (m < 300 && low ~ /\.(mnn(\.weight)?|gguf|ggml|safetensors|onnx|ort|tflite|lite|pte|ptl|task|mlmodel|rknn|tmfile|pdmodel|pdiparams|mindir|nb)$/) {
                  m++; printf "MF\t%s\t%s\t%s\n", ident, container, path
                }
                if (r < 100 && low ~ /(lib.*(mnn|onnxruntime|tensorflowlite|tflite|ncnn|executorch|libtorch|llama|ggml|qnn|snpe).*\.(dylib|framework\/.*)|\/(mnn|onnxruntime|tensorflowlite|ncnn|executorch|llama|ggml)\.framework\/)/) {
                  r++; printf "R\t%s\t%s\t%s\n", ident, container, path
                }
                if (c < 100 && low ~ /(llm|model|mnn|qwen|rerank|userintent|prompt|embedding|intent).*(\.json|\.plist|\.txt|\.cfg|\.conf|\.ini|\.properties)$/) {
                  c++; printf "CF\t%s\t%s\t%s\n", ident, container, path
                }
              }
            }
          ' | while IFS="${'$'}TAB" read -r tag a1 a2 a3; do
            case "${'$'}tag" in
              MF)
                size=${'$'}(stat -f %z "${'$'}a3" 2>/dev/null || echo 0)
                printf 'M\t%s\t%s\t%s\t%s\n' "${'$'}a1" "${'$'}a2" "${'$'}size" "${'$'}a3"
                ;;
              CF)
                size=${'$'}(stat -f %z "${'$'}a3" 2>/dev/null || echo 0)
                printf 'C\t%s\t%s\t%s\t%s\n' "${'$'}a1" "${'$'}a2" "${'$'}size" "${'$'}a3"
                ;;
              M)
                printf 'M\t%s\t%s\t%s\n' "${'$'}a1" "${'$'}a2" "${'$'}a3"
                ;;
              *)
                printf '%s\t%s\t%s\t%s\n' "${'$'}tag" "${'$'}a1" "${'$'}a2" "${'$'}a3"
                ;;
            esac
          done
        }

        scan_app() {
          app="${'$'}1"
          info="${'$'}app/Info.plist"
          [ -f "${'$'}info" ] || return
          ident=${'$'}(plist_value CFBundleIdentifier "${'$'}info")
          [ -z "${'$'}ident" ] && { printf 'X\tcannot-read-bundle-id\t%s\n' "${'$'}app"; return; }
          version=${'$'}(plist_value CFBundleVersion "${'$'}info")
          display=${'$'}(plist_value CFBundleDisplayName "${'$'}info")
          [ -z "${'$'}display" ] && display=${'$'}(plist_value CFBundleName "${'$'}info")
          case "${'$'}app" in
            /var/containers/Bundle/Application/*) system=no ;;
            *) system=yes ;;
          esac
          printf 'A\t%s\t%s\t%s\t%s\t%s\n' "${'$'}ident" "${'$'}version" "${'$'}system" "${'$'}app" "${'$'}display"
          if [ "${'$'}system" = "no" ] || [ "${'$'}INCLUDE_SYSTEM" = "1" ]; then
            scan_root "${'$'}ident" BUNDLE "${'$'}app"
          fi
        }

        for root in /var/containers/Bundle/Application /Applications /System/Applications; do
          [ -d "${'$'}root" ] || continue
          find "${'$'}root" -type d -name '*.app' -prune -print 2>/dev/null | while IFS= read -r app; do
            scan_app "${'$'}app"
          done
        done

        find /var/mobile/Containers/Data/Application -name '.com.apple.mobile_container_manager.metadata.plist' -print 2>/dev/null \
          | while IFS= read -r metadata; do
            ident=${'$'}(plist_value MCMMetadataIdentifier "${'$'}metadata")
            [ -z "${'$'}ident" ] && continue
            data=${'$'}{metadata%/*}
            printf 'D\t%s\t%s\n' "${'$'}ident" "${'$'}data"
            case "${'$'}ident" in
              com.apple.*|group.com.apple.*) [ "${'$'}INCLUDE_SYSTEM" = "1" ] && scan_root "${'$'}ident" DATA "${'$'}data" ;;
              *) scan_root "${'$'}ident" DATA "${'$'}data" ;;
            esac
          done

        find /var/mobile/Containers/Shared/AppGroup -name '.com.apple.mobile_container_manager.metadata.plist' -print 2>/dev/null \
          | while IFS= read -r metadata; do
            ident=${'$'}(plist_value MCMMetadataIdentifier "${'$'}metadata")
            [ -z "${'$'}ident" ] && continue
            group=${'$'}{metadata%/*}
            printf 'G\t%s\t%s\n' "${'$'}ident" "${'$'}group"
            case "${'$'}ident" in
              com.apple.*|group.com.apple.*) [ "${'$'}INCLUDE_SYSTEM" = "1" ] && scan_root "${'$'}ident" APP_GROUP "${'$'}group" ;;
              *) scan_root "${'$'}ident" APP_GROUP "${'$'}group" ;;
            esac
          done

        printf '#DONE\n'
    """.trimIndent() + "\n"

    private fun sshFailureHint(output: String): String = when {
        output.contains("Permission denied", ignoreCase = true) ->
            "SSH 认证失败；确认 --user、--identity 和 iPad 上的 OpenSSH 配置。"
        output.contains("Connection refused", ignoreCase = true) ->
            "SSH 端口没有监听；请先通过 iproxy 将本机端口转发到设备上的 SSH 服务端口（常见为 22 或 44），或用 --port 指定对应端口。"
        output.contains("kex_exchange_identification", ignoreCase = true) ||
            output.contains("Connection reset", ignoreCase = true) ||
            output.contains("Connection closed", ignoreCase = true) ->
            "TCP 已连上本地转发端口，但设备端未完成 SSH 握手：可能是 iproxy 转发的目标端口与设备实际运行的 SSH 服务不一致，或设备端 SSH 服务未启动。" +
                "请解锁设备确认越狱环境与 SSH 服务正常，并核对 iproxy 转发端口。"
        output.contains("Host key verification failed", ignoreCase = true) ->
            "SSH 主机密钥不匹配；检查 --known-hosts 或移除旧密钥。"
        else -> "检查 iproxy 转发端口、SSH 密钥（--identity）、root 用户和设备解锁状态。"
    }

    companion object {
        private const val MAX_CONFIG_BYTES = 2L * 1024 * 1024
        private const val MAX_CONFIG_READS = 300
    }
}
