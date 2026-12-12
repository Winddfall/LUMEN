package dev.lumen.model

import dev.lumen.SignalKind
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BinaryScannerTest {
    /** Strings observed in the Taobao4iPhone Mach-O, padded with binary noise. */
    private fun taobaoLikeBinary(): ByteArray = fakeBinary(
        "llm_weight", "llm.mnn.weight", "embeddings_bf16.bin", "load_disk_embedding_only",
        "Unable to open llm_config file: ", "llm_config", "llm_model", "chat_template",
        "[MNN:LLM] Load Lora error",
        "NSt3__120__shared_ptr_pointerIPN3MNN11Transformer3LlmEZZ76-[TaoLiveLLMInferenceEngineWrapper loadLoraFromDir:loraId:memoryCompletion:]",
        "TaoLiveLLMServiceImpl", "TaoLiveLLMDownloadCore", "enableTaoLiveLLM",
        """{"llmBaseModelUrl": "https://mold.diantao.cn/mnn/qwen25_base_v8_mnn_3_6_1_2.zip", "llmReportRawText": "all", "llmRawTextSamplePercent": 100}""",
        "N3MNN11Transformer13Qwen3RerankerE",
        "FloralWhite", "keyDarkModeSystemColorAppearanceChangeNotificationName",
    )

    @Test
    fun `taobao style binary is judged llm capable with explainable signals`() {
        val evidence = BinaryScanner.scan("BUNDLE", "/x/Taobao4iPhone", ByteArrayInputStream(taobaoLikeBinary()))

        assertNotNull(evidence)
        assertTrue(BinaryScanner.isLlmCapable(evidence))
        val kinds = evidence.kinds
        listOf(
            SignalKind.LLM_RUNTIME, SignalKind.LLM_LOADER, SignalKind.TOKENIZER, SignalKind.LORA,
            SignalKind.REMOTE_MODEL, SignalKind.MODEL_FAMILY, SignalKind.BUSINESS,
            SignalKind.FEATURE_FLAG, SignalKind.RAW_TEXT_REPORT, SignalKind.RERANKER,
        ).forEach { assertTrue(it in kinds, "missing $it in $kinds") }

        val url = evidence.signals.single { it.kind == SignalKind.REMOTE_MODEL }.pattern
        assertEquals("model-url:https://mold.diantao.cn/mnn/qwen25_base_v8_mnn_3_6_1_2.zip", url)
        assertTrue(evidence.signals.any { it.kind == SignalKind.MODEL_FAMILY && it.pattern.endsWith("qwen25") })
        assertNotNull(evidence.sha256)
    }

    @Test
    fun `isolated keywords do not make an llm verdict`() {
        val evidence = BinaryScanner.scan(
            "BUNDLE", "/x/Other",
            ByteArrayInputStream(fakeBinary("llm_model", "MPQwenClickEventHandler", "FloralWhite")),
        )

        assertNotNull(evidence)
        assertFalse(BinaryScanner.isLlmCapable(evidence))
    }

    @Test
    fun `colour names and generic ui strings produce no signals`() {
        assertNull(
            BinaryScanner.scan(
                "BUNDLE", "/x/Plain",
                ByteArrayInputStream(fakeBinary("floralwhite", "printColorAdjust", "TBKMPTBLChannelOrangeUtilsKt")),
            )
        )
    }

    @Test
    fun `chinese system prompt is found in utf8 and utf16 and redacted by default`() {
        val prompt = "你是一个淘宝购后场景电商推荐系统的导购专家，擅长挖掘用户意图。请根据用户行为输出推荐理由。"
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0, 1, 2))
        out.write(prompt.toByteArray(Charsets.UTF_8))
        out.write(byteArrayOf(0, 0, 7))
        out.write(prompt.toByteArray(Charsets.UTF_16LE))
        out.write(byteArrayOf(0, 0))

        val evidence = BinaryScanner.scan("DATA", "/x/blob", ByteArrayInputStream(out.toByteArray()))
        assertNotNull(evidence)
        val prompts = evidence.signals.filter { it.kind == SignalKind.PROMPT }
        assertTrue(prompts.isNotEmpty())
        assertTrue(prompts.all { it.sample.contains("--show-sensitive") }, prompts.toString())

        val revealed = BinaryScanner.scan("DATA", "/x/blob", ByteArrayInputStream(out.toByteArray()), includeSensitive = true)
        assertTrue(revealed!!.signals.any { it.kind == SignalKind.PROMPT && it.sample.contains("导购专家") })
    }

    @Test
    fun `string extractor reports both encodings with offsets`() {
        val found = mutableListOf<Pair<Long, String>>()
        val data = byteArrayOf(0) + "hello world".toByteArray() + byteArrayOf(0, 0) + "推荐模型".toByteArray(Charsets.UTF_16LE)
        StringExtractor { offset, text -> found += offset to text }.apply {
            feed(data, data.size)
            finish()
        }
        assertTrue(found.contains(1L to "hello world"), found.toString())
        assertTrue(found.any { it.second == "推荐模型" && it.first == 14L }, found.toString())
    }

    @Test
    fun `content probe identifies weights and archives by magic`() {
        assertEquals(ContentProbe.Kind.GGUF, ContentProbe.identify("GGUF\u0003\u0000\u0000\u0000".toByteArray(Charsets.ISO_8859_1)))
        assertEquals(ContentProbe.Kind.ZIP, ContentProbe.identify(byteArrayOf(0x50, 0x4B, 3, 4, 0, 0)))
        assertEquals(ContentProbe.Kind.TFLITE, ContentProbe.identify("\u0018\u0000\u0000\u0000TFL3".toByteArray(Charsets.ISO_8859_1)))
        assertEquals(ContentProbe.Kind.MACHO, ContentProbe.identify(byteArrayOf(0xCF.toByte(), 0xFA.toByte(), 0xED.toByte(), 0xFE.toByte())))
        val header = """{"__metadata__":{}}"""
        val safetensors = ByteArray(8).also { it[0] = header.length.toByte() } + header.toByteArray()
        assertEquals(ContentProbe.Kind.SAFETENSORS, ContentProbe.identify(safetensors))
        assertNull(ContentProbe.identify("plain text file".toByteArray()))
    }

    @Test
    fun `zip central directory is read from the tail only`() {
        val bytes = ByteArrayOutputStream().also { raw ->
            java.util.zip.ZipOutputStream(raw).use { zip ->
                listOf("qwen25/llm.mnn", "qwen25/llm.mnn.weight", "qwen25/tokenizer.txt", "qwen25/llm_config.json").forEach {
                    zip.putNextEntry(java.util.zip.ZipEntry(it))
                    zip.write(ByteArray(4096) { index -> (index % 7).toByte() })
                    zip.closeEntry()
                }
            }
        }.toByteArray()
        val tail = bytes.copyOfRange(bytes.size - 400, bytes.size)

        val entries = ZipDirectory.entries(tail)

        assertEquals(4, entries.size)
        assertTrue(entries.all { ContentProbe.isModelEntry(it.name) })
        assertEquals(4096L, entries.first().size)
    }

    @Test
    fun `chunk boundary signals and deferred hash work as expected`() {
        val payload = ByteArray(300_000) { 0x01 }
        val markerUtf8 = "llama_decode".toByteArray(Charsets.UTF_8)
        // Place across the 131072 (128 KiB) boundary
        markerUtf8.copyInto(payload, 131_068)
        val promptUtf16Be = "你是一个导购专家".toByteArray(Charsets.UTF_16BE)
        promptUtf16Be.copyInto(payload, 262_140)

        var hashCalls = 0
        val evidence = BinaryScanner.scan(
            container = "BUNDLE",
            path = "/x/chunked",
            input = ByteArrayInputStream(payload),
            declaredSize = payload.size.toLong(),
            computeHash = {
                hashCalls++
                "deadbeef"
            },
        )
        assertNotNull(evidence)
        assertEquals("deadbeef", evidence.sha256)
        assertEquals(1, hashCalls)
        assertTrue(SignalKind.LLM_RUNTIME in evidence.kinds)
        assertTrue(SignalKind.PROMPT in evidence.kinds)

        var skippedHashCalls = 0
        val empty = BinaryScanner.scan(
            container = "BUNDLE",
            path = "/x/clean",
            input = ByteArrayInputStream(ByteArray(65_536) { 0x01 }),
            declaredSize = 65_536L,
            computeHash = {
                skippedHashCalls++
                "unused"
            },
        )
        assertNull(empty)
        assertEquals(0, skippedHashCalls)
    }

    private fun fakeBinary(vararg strings: String): ByteArray {
        val out = ByteArrayOutputStream()
        strings.forEachIndexed { index, text ->
            out.write(byteArrayOf(0xCF.toByte(), (index and 0xFF).toByte(), 0, 0x01))
            out.write(text.toByteArray(Charsets.UTF_8))
            out.write(0)
        }
        return out.toByteArray()
    }
}
