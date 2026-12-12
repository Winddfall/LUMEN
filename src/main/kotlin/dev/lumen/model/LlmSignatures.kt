package dev.lumen.model

import dev.lumen.BinarySignal
import dev.lumen.SignalKind

/**
 * Catalogue of strings that indicate an on-device LLM code path.
 *
 * Literal signatures are matched case-sensitively as substrings (fast path);
 * regex signatures run only on strings that pass a cheap lowercase prefilter.
 */
object LlmSignatures {
    private sealed class Signature(val kind: SignalKind, val id: String) {
        abstract fun match(text: String, lower: String): String?
    }

    private class Literal(kind: SignalKind, val needle: String, val ignoreCase: Boolean = false) :
        Signature(kind, needle) {
        private val lowerNeedle = needle.lowercase()
        override fun match(text: String, lower: String): String? =
            if (if (ignoreCase) lower.contains(lowerNeedle) else text.contains(needle)) needle else null
    }

    private class Pattern(
        kind: SignalKind,
        id: String,
        val prefilter: List<String>,
        val regex: Regex,
        val group: Int = 0,
    ) : Signature(kind, id) {
        override fun match(text: String, lower: String): String? {
            if (prefilter.none(lower::contains)) return null
            val found = regex.find(text) ?: return null
            return found.groups[group]?.value ?: found.value
        }
    }

    private val SIGNATURES: List<Signature> = listOf(
        // Inference engines that run autoregressive LLMs.
        Literal(SignalKind.LLM_RUNTIME, "MNN11Transformer3Llm"),
        Literal(SignalKind.LLM_RUNTIME, "[MNN:LLM]"),
        Literal(SignalKind.LLM_RUNTIME, "mnn-llm"),
        Literal(SignalKind.LLM_RUNTIME, "LLM in error state"),
        Literal(SignalKind.LLM_RUNTIME, "llama_model_load"),
        Literal(SignalKind.LLM_RUNTIME, "llama_decode"),
        Literal(SignalKind.LLM_RUNTIME, "llama_new_context_with_model"),
        Literal(SignalKind.LLM_RUNTIME, "gguf_init_from_file"),
        Literal(SignalKind.LLM_RUNTIME, "ggml_backend_metal"),
        Literal(SignalKind.LLM_RUNTIME, "mlc_llm"),
        Literal(SignalKind.LLM_RUNTIME, "MLCEngine"),
        Literal(SignalKind.LLM_RUNTIME, "mediapipe/tasks/genai"),
        Literal(SignalKind.LLM_RUNTIME, "LlmInference"),
        Literal(SignalKind.LLM_RUNTIME, "OgaGenerator"),
        Literal(SignalKind.LLM_RUNTIME, "onnxruntime-genai"),
        Literal(SignalKind.LLM_RUNTIME, "executorch/examples/models/llama"),
        Literal(SignalKind.LLM_RUNTIME, "TextLLMRunner"),
        Literal(SignalKind.LLM_RUNTIME, "MLXLLM"),
        Literal(SignalKind.LLM_RUNTIME, "FoundationModels"),
        Literal(SignalKind.LLM_RUNTIME, "LanguageModelSession"),

        // MNN-LLM / generic loader configuration keys.
        Literal(SignalKind.LLM_LOADER, "llm_config"),
        Literal(SignalKind.LLM_LOADER, "llm_model"),
        Literal(SignalKind.LLM_LOADER, "llm_weight"),
        Literal(SignalKind.LLM_LOADER, "llm.mnn.weight"),
        Literal(SignalKind.LLM_LOADER, "embeddings_bf16.bin"),
        Literal(SignalKind.LLM_LOADER, "load_disk_embedding_only"),
        Literal(SignalKind.LLM_LOADER, "mnn_cachefile.bin"),
        Literal(SignalKind.LLM_LOADER, "tie_embeddings"),
        Literal(SignalKind.LLM_LOADER, "attention_mask"),
        Literal(SignalKind.LLM_LOADER, "kv_cache"),
        Literal(SignalKind.LLM_LOADER, "max_new_tokens"),

        Literal(SignalKind.TOKENIZER, "chat_template"),
        Literal(SignalKind.TOKENIZER, "apply_chat_template"),
        Literal(SignalKind.TOKENIZER, "tokenizer_file"),
        Literal(SignalKind.TOKENIZER, "tokenizer.txt"),
        Literal(SignalKind.TOKENIZER, "tokenizer.json"),
        Literal(SignalKind.TOKENIZER, "tokenizer.model"),
        Literal(SignalKind.TOKENIZER, "<|im_start|>"),
        Literal(SignalKind.TOKENIZER, "<|im_end|>"),
        Literal(SignalKind.TOKENIZER, "<|endoftext|>"),
        Literal(SignalKind.TOKENIZER, "<start_of_turn>"),
        Literal(SignalKind.TOKENIZER, "<|begin_of_text|>"),

        Literal(SignalKind.LORA, "create_lora"),
        Literal(SignalKind.LORA, "_lora.mnn"),
        Literal(SignalKind.LORA, "LoRA adapter"),
        Literal(SignalKind.LORA, "loadLoraFromDir"),
        Literal(SignalKind.LORA, "lora_path"),
        Pattern(
            SignalKind.LORA, "lora-archive", listOf("lora"),
            Regex("""[A-Za-z0-9_.-]*lora[A-Za-z0-9_.-]*\.(?:zip|mnn|bin|safetensors|gguf)""", RegexOption.IGNORE_CASE),
        ),

        Literal(SignalKind.RERANKER, "Qwen3Reranker"),
        Literal(SignalKind.RERANKER, "GteReranker"),
        Literal(SignalKind.RERANKER, "RerankerBase"),
        Literal(SignalKind.RERANKER, "create_reranker"),
        Literal(SignalKind.RERANKER, "create_embedding"),

        Pattern(
            SignalKind.MODEL_FAMILY, "model-family",
            listOf("qwen", "llama", "gemma", "phi-", "phi3", "mistral", "deepseek", "chatglm",
                "baichuan", "internlm", "minicpm", "tongyi"),
            Regex(
                """(?i)(?<![a-z])(qwen[0-9.]*(?:[-_ ]?[0-9.]+b)?|llama[-_ ]?[0-9.]+|gemma[-_ ]?[0-9]*|phi[-_]?[0-9.]+|""" +
                    """mistral|deepseek[-_a-z0-9]*|chatglm[0-9]*|baichuan[0-9]*|internlm[0-9]*|minicpm[-_a-z0-9]*|tongyi)(?![a-z])"""
            ),
            group = 1,
        ),

        Literal(SignalKind.PROMPT, "system_prompt"),
        Literal(SignalKind.PROMPT, "systemPrompt"),
        Literal(SignalKind.PROMPT, "<|im_start|>system"),
        Literal(SignalKind.PROMPT, "_prompt.txt"),
        Pattern(
            SignalKind.PROMPT, "zh-system-prompt",
            listOf("你是", "你的任务", "擅长", "请根据", "你需要"),
            Regex("""(你是一[个名位]|你是[^，。,\n]{0,12}(助手|专家|模型|客服|导购)|你的任务是|请根据[^。\n]{0,30}(判断|回答|输出|生成)|擅长[^。\n]{0,12}意图)"""),
        ),
        Pattern(
            SignalKind.PROMPT, "en-system-prompt", listOf("you are a", "you are an"),
            Regex("""(?i)you are an? [a-z ,-]{0,40}(assistant|expert|model|agent)"""),
        ),

        Pattern(
            SignalKind.REMOTE_MODEL, "model-url", listOf("http"),
            Regex(
                """https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+?\.(?:zip|mnn|weight|gguf|bin|safetensors|onnx|tflite|task|mlmodelc?|tar|tgz)(?![A-Za-z0-9])""",
                RegexOption.IGNORE_CASE,
            ),
        ),

        Pattern(
            SignalKind.FEATURE_FLAG, "llm-flag", listOf("llm"),
            Regex(
                """[A-Za-z0-9_]*(?:LLM|Llm|llm)[A-Za-z0-9_]*(?:[Ee]nable|[Ss]witch|[Cc]onfig|[Dd]ownload|[Ll]oad|[Ii]nference|[Gg]ray|[Ww]hite[Ll]ist|[Oo]pen)[A-Za-z0-9_]*|""" +
                    """(?:enable|disable|open|switch)[A-Za-z0-9_]*(?:LLM|Llm)[A-Za-z0-9_]*"""
            ),
        ),

        Pattern(
            SignalKind.BUSINESS, "llm-class", listOf("llm"),
            Regex(
                """[A-Z][A-Za-z0-9]*(?:LLM|Llm)[A-Za-z0-9]*(?:Service|Engine|Manager|Wrapper|Core|Impl|Scheduler|Downloader|Observer|Client|Runner|Session|Buffer)"""
            ),
        ),

        Pattern(
            SignalKind.RAW_TEXT_REPORT, "raw-text-report", listOf("rawtext", "raw_text", "reportraw", "report_raw"),
            Regex("""(?i)[A-Za-z0-9_]*(?:report[_]?raw[_]?text|raw[_]?text[_]?(?:sample|max|report|upload))[A-Za-z0-9_]*"""),
        ),

        Literal(SignalKind.INTENT, "NGUserIntent"),
        Literal(SignalKind.INTENT, "UserIntent", ignoreCase = false),
        Literal(SignalKind.INTENT, "TBIntents"),
        Literal(SignalKind.INTENT, "intent_model", ignoreCase = true),
    )

    private const val MAX_SAMPLE_CHARS = 320

    internal val byteMatcher: ByteAhoCorasick by lazy {
        val builder = ByteAhoCorasick.Builder()
        val keywords = LinkedHashSet<String>()
        for (signature in SIGNATURES) {
            when (signature) {
                is Literal -> keywords += signature.needle
                is Pattern -> keywords.addAll(signature.prefilter)
            }
        }
        for (keyword in keywords) {
            builder.add(keyword.toByteArray(Charsets.UTF_8), ByteAhoCorasick.TAG_UTF8)
            builder.add(keyword.toByteArray(Charsets.UTF_16LE), ByteAhoCorasick.TAG_UTF16LE)
            builder.add(keyword.toByteArray(Charsets.UTF_16BE), ByteAhoCorasick.TAG_UTF16BE)
        }
        builder.build()
    }

    /** Every signature that matched [text]. */
    fun scan(text: String, offset: Long? = null, includeSensitive: Boolean = false): List<BinarySignal> {
        if (text.length < 3) return emptyList()
        val lower = text.lowercase()
        val hits = ArrayList<BinarySignal>(2)
        for (signature in SIGNATURES) {
            val matched = signature.match(text, lower) ?: continue
            hits += BinarySignal(
                kind = signature.kind,
                pattern = if (signature is Pattern) "${signature.id}:$matched" else signature.id,
                sample = sampleFor(signature.kind, text, matched, includeSensitive),
                offset = offset,
            )
        }
        return hits
    }

    private fun sampleFor(kind: SignalKind, text: String, matched: String, includeSensitive: Boolean): String {
        val trimmed = text.trim()
        // Prompt bodies are user-facing secrets of the app; only key names stay visible.
        if (kind == SignalKind.PROMPT && !includeSensitive && trimmed.length > matched.length + 8) {
            return "${trimmed.take(24)}…（${trimmed.length} chars, sha256 ${
                sha256(trimmed.toByteArray(Charsets.UTF_8)).take(16)
            }，用 --show-sensitive 展开）"
        }
        if (trimmed.length <= MAX_SAMPLE_CHARS) return trimmed
        val at = trimmed.indexOf(matched).coerceAtLeast(0)
        val start = (at - MAX_SAMPLE_CHARS / 3).coerceAtLeast(0)
        val end = (start + MAX_SAMPLE_CHARS).coerceAtMost(trimmed.length)
        return (if (start > 0) "…" else "") + trimmed.substring(start, end) + (if (end < trimmed.length) "…" else "")
    }
}
