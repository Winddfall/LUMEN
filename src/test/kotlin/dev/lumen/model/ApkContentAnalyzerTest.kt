package dev.lumen.model

import dev.lumen.SignalKind
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ApkContentAnalyzerTest {
    private fun apk(entries: Map<String, ByteArray>): File {
        val file = Files.createTempFile("lumen-test-", ".apk").toFile().apply { deleteOnExit() }
        ZipOutputStream(file.outputStream()).use { zip ->
            entries.forEach { (name, bytes) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    private fun dex(vararg strings: String): ByteArray =
        ("dex\n035\u0000" + strings.joinToString("\u0000", postfix = "\u0000")).toByteArray()

    @Test
    fun `apk with llm runtime and qwen strings is code present`() {
        val file = apk(
            mapOf(
                "classes.dex" to dex(
                    "TaoLiveLLMServiceImpl",
                    "com/taobao/search/sf/qwen_assistant/QwenItemInfoRecorderImpl",
                    "[MNN:LLM] Load Lora error", "llm_config", "llm_model", "llm.mnn.weight", "chat_template",
                    "https://mold.diantao.cn/mnn/qwen25_base_v8_mnn_3_6_1_2.zip",
                ),
            )
        )

        val findings = ApkContentAnalyzer.inspect(file)
        val dexEvidence = assertNotNull(findings.evidence.singleOrNull { it.path.endsWith("classes.dex") })
        assertTrue(SignalKind.MODEL_FAMILY in dexEvidence.kinds)
        assertTrue(BinaryScanner.isLlmCapable(dexEvidence))
        assertEquals(1, findings.files)

    }

    @Test
    fun `apk without llm signals yields no evidence`() {
        val file = apk(mapOf("classes.dex" to dex("android/app/Activity", "okhttp3/OkHttpClient")))

        val findings = ApkContentAnalyzer.inspect(file)
        assertTrue(findings.evidence.isEmpty())
        assertTrue(findings.models.isEmpty())
    }

    @Test
    fun `bundled gguf weights are reported as model artifacts`() {
        val gguf = "GGUF".toByteArray() + ByteArray(2048)
        val file = apk(mapOf("assets/models/tiny.gguf" to gguf))

        val findings = ApkContentAnalyzer.inspect(file)
        assertTrue(findings.models.any { it.path.endsWith("tiny.gguf") })
    }

    @Test
    fun `large media and compiled android xml are skipped while renamed models are still probed`() {
        val fakeMp4 = ByteArray(1_200_000).also { buf ->
            "ftyp".toByteArray().copyInto(buf, 4)
            "llama_decode".toByteArray().copyInto(buf, 4096)
        }
        val fakeAxml = byteArrayOf(0x03, 0x00, 0x08, 0x00) + "llama_decode\u0000llm_model".toByteArray()
        val renamedGguf = ByteArray(1_200_000).also { buf ->
            "GGUF".toByteArray().copyInto(buf, 0)
        }
        val file = apk(
            mapOf(
                "assets/intro.mp4" to fakeMp4,
                "res/layout/activity_main.xml" to fakeAxml,
                "assets/blob.pak" to renamedGguf,
                "classes.dex" to dex("llama_decode", "llm_model"),
            )
        )

        val findings = ApkContentAnalyzer.inspect(file)
        assertEquals(1, findings.evidence.size)
        val dexEvidence = findings.evidence.single()
        assertTrue(dexEvidence.path.endsWith("classes.dex"))
        assertEquals(64, dexEvidence.sha256?.length)
        assertTrue(findings.models.any { it.path.endsWith("assets/blob.pak") })
        assertEquals(2, findings.files)
    }

    @Test
    fun `large high-entropy opaque asset blob is skipped while res raw xml is scanned`() {
        val rng = java.util.Random(7)
        val opaqueBlob = ByteArray(4 * 1024 * 1024 + 1024).also { buf ->
            rng.nextBytes(buf)
            "llama_decode".toByteArray().copyInto(buf, 8192)
        }
        val rawXml = "<config>llama_decode llm_model</config>".toByteArray()
        val file = apk(
            mapOf(
                "assets/game_pack.dat" to opaqueBlob,
                "res/raw/llm_cfg.xml" to rawXml,
                "res/layout/main.xml" to "<layout>llama_decode</layout>".toByteArray(),
            )
        )

        val findings = ApkContentAnalyzer.inspect(file)
        assertEquals(1, findings.evidence.size)
        assertTrue(findings.evidence.single().path.endsWith("res/raw/llm_cfg.xml"))
        assertEquals(1, findings.files)
    }
}
