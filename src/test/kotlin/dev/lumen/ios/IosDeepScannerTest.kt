package dev.lumen.ios

import dev.lumen.CapabilityStage
import dev.lumen.ModelCategory
import dev.lumen.risk.CapabilityAssessor
import dev.lumen.risk.RiskPolicy
import dev.lumen.RiskLevel
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Plays back the device scripts against an in-memory filesystem, so the
 * listing → planning → framed fetch → analysis path is exercised end to end.
 */
class IosDeepScannerTest {
    private val bundle = "/var/containers/Bundle/Application/B/Taobao4iPhone.app"
    private val data = "/var/mobile/Containers/Data/Application/D"

    private fun binary(vararg strings: String): ByteArray = ByteArrayOutputStream().apply {
        strings.forEach { write(byteArrayOf(0xCF.toByte(), 0xFA.toByte(), 0, 1)); write(it.toByteArray()); write(0) }
    }.toByteArray()

    private val llmBinary = binary(
        "[MNN:LLM] Load Lora error", "llm_config", "llm_model", "llm.mnn.weight", "chat_template",
        "TaoLiveLLMServiceImpl", "https://mold.diantao.cn/mnn/qwen25_base_v8_mnn_3_6_1_2.zip",
    )

    private class FakeDevice(val files: Map<String, ByteArray>, val executables: Set<String>) : IosRemote {
        override val targetLabel = "root@fake:2222"
        val scripts = mutableListOf<String>()

        override fun exec(script: String, timeoutSec: Long): SshResult {
            scripts += script
            val nonce = Regex("N='([0-9a-f]+)'").find(script)!!.groupValues[1]
            val out = ByteArrayOutputStream()
            fun info(text: String) = out.write("\n#LUMEN-INFO-$nonce\t$text\n".toByteArray())
            script.lineSequence().forEach { line ->
                val args = Regex("'((?:[^']|'\"'\"')*)'|(\\S+)").findAll(line).map {
                    it.groupValues[1].ifEmpty { it.groupValues[2] }.replace("'\"'\"'", "'")
                }.toList()
                when (args.firstOrNull()) {
                    "ls_root" -> files.filterKeys { it.startsWith(args[2] + "/") }.forEach { (path, bytes) ->
                        out.write("#LUMEN-LS-$nonce\t${args[1]}\t${bytes.size}\t$path\n".toByteArray())
                    }
                    "exec_of" -> executables.filter { it.startsWith(args[1]) }.forEach { info("EXEC\t$it") }
                    "emit" -> {
                        val (mode, container, size, n, path) = args.drop(1)
                        val bytes = files[path]
                        if (bytes == null || path.contains("locked")) {
                            out.write("\n#LUMEN-MISS-$nonce\t$path\n".toByteArray())
                        } else {
                            out.write("\n#LUMEN-FILE-$nonce\t$mode\t$container\t$size\t$path\n".toByteArray())
                            out.write(
                                when (mode) {
                                    "HEAD" -> bytes.copyOf(minOf(bytes.size, n.toInt()))
                                    "TAIL" -> bytes.copyOfRange(maxOf(0, bytes.size - n.toInt()), bytes.size)
                                    else -> bytes
                                }
                            )
                            out.write("\n#LUMEN-END-$nonce\n".toByteArray())
                        }
                    }
                    "info" -> info(args[1])
                }
            }
            return SshResult(0, String(out.toByteArray(), Charsets.ISO_8859_1))
        }
    }

    private fun zipOf(vararg names: String): ByteArray = ByteArrayOutputStream().also { raw ->
        java.util.zip.ZipOutputStream(raw).use { zip ->
            names.forEach { zip.putNextEntry(java.util.zip.ZipEntry(it)); zip.write(ByteArray(2048)); zip.closeEntry() }
        }
    }.toByteArray()

    @Test
    fun `binary only capability is reported as code present`() {
        val device = FakeDevice(
            files = mapOf(
                "$bundle/Taobao4iPhone" to llmBinary,
                "$bundle/Info.plist" to "<plist/>".toByteArray(),
                "$bundle/logo.png" to ByteArray(10),
                "$data/Documents/MNNRTModels/.keep" to ByteArray(0),
                "$data/Library/Preferences/com.taobao.taobao4iphone.plist" to "theme=dark".toByteArray(),
            ),
            executables = setOf("$bundle/Taobao4iPhone"),
        )
        val result = IosDeepScanner(device).scan(
            listOf(IosDeepScanner.Root("BUNDLE", bundle), IosDeepScanner.Root("DATA", data)),
            includeSensitive = false,
        )

        assertEquals(1, result.coverage.binariesScanned)
        assertTrue(result.binaryEvidence.any { it.path.endsWith("/Taobao4iPhone") })
        val app = dev.lumen.AppScan(
            packageName = "com.taobao.taobao4iphone", versionCode = 1, uid = null, isSystem = false,
            installer = null, apkPaths = emptyList(), modelArtifacts = result.models,
            weakClues = result.weakClues, binaryEvidence = result.binaryEvidence,
        )
        val verdict = CapabilityAssessor.assess(app)
        assertEquals(CapabilityStage.CODE_PRESENT, verdict.stage)
        assertTrue(verdict.isLlm)
        assertTrue(verdict.chain.any { it.contains("mold.diantao.cn") }, verdict.chain.toString())

        val risk = RiskPolicy.assess(app.copy(verdict = verdict))!!
        assertEquals(RiskLevel.INFO, risk.level)
        assertTrue(risk.title.contains("内置端侧 LLM"))
    }

    @Test
    fun `downloaded config archive and renamed weights escalate the stage`() {
        val gguf = "GGUF".toByteArray() + ByteArray(30 * 1024 * 1024)
        val device = FakeDevice(
            files = mapOf(
                "$bundle/Taobao4iPhone" to llmBinary,
                "$data/Library/Caches/orange/taoLiveLLMConfigV2" to
                    """{"enableTaoLiveLLM":"true","llmBaseModelUrl":"https://mold.diantao.cn/mnn/qwen25_base_v9.zip"}""".toByteArray(),
                "$data/Documents/tbliveLLMFiles/base.zip" to zipOf("qwen25/llm.mnn", "qwen25/llm.mnn.weight", "qwen25/tokenizer.txt"),
                "$data/Documents/NGUserIntent/blob.dat" to gguf,
                "$data/Documents/locked.db" to ByteArray(10),
            ),
            executables = setOf("$bundle/Taobao4iPhone"),
        )
        val result = IosDeepScanner(device).scan(
            listOf(IosDeepScanner.Root("BUNDLE", bundle), IosDeepScanner.Root("DATA", data)),
            includeSensitive = false,
        )

        val archive = result.models.single { it.format == "压缩包内模型" }
        assertEquals(ModelCategory.LLM, archive.category)
        assertTrue(archive.evidence.any { it.contains("llm.mnn.weight") })
        val renamed = result.models.single { it.path.endsWith("blob.dat") }
        assertEquals(ModelCategory.LLM, renamed.category)
        assertTrue(result.warnings.any { it.contains("无法读取") })
        assertTrue(result.weakClues.any { it.kind == "non-empty-model-directory" && it.path.endsWith("/NGUserIntent") })

        val app = dev.lumen.AppScan(
            packageName = "com.taobao.taobao4iphone", versionCode = 1, uid = null, isSystem = false,
            installer = null, apkPaths = emptyList(), modelArtifacts = result.models,
            configArtifacts = result.configs, weakClues = result.weakClues, binaryEvidence = result.binaryEvidence,
        )
        val verdict = CapabilityAssessor.assess(app)
        assertEquals(CapabilityStage.WEIGHTS_ON_DISK, verdict.stage)
        assertTrue(CapabilityAssessor.enabledFlags(app).contains("enableTaoLiveLLM=true"), CapabilityAssessor.enabledFlags(app).toString())
        assertEquals(RiskLevel.REVIEW, RiskPolicy.assess(app.copy(verdict = verdict))!!.level)
    }

    @Test
    fun `device scripts pass posix shell syntax check`() {
        val device = FakeDevice(mapOf("$data/a b'c.json" to "{}".toByteArray()), emptySet())
        IosDeepScanner(device).scan(listOf(IosDeepScanner.Root("DATA", data)), includeSensitive = false)
        assertTrue(device.scripts.size >= 2)
        device.scripts.forEach { script ->
            val file = Files.createTempFile("lumen-deep-", ".sh").toFile()
            file.writeText(script)
            val process = ProcessBuilder("/bin/sh", "-n", file.absolutePath).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            assertEquals(0, process.waitFor(), output)
            file.delete()
        }
    }
}
