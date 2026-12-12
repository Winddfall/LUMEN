package dev.lumen.model

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import dev.lumen.ConfigArtifact
import dev.lumen.PromptEvidence

object ConfigInspector {
    private val MODEL_KEYS = setOf(
        "llm_model", "llm_weight", "model", "model_path", "modelpath",
        "weight", "weights", "weight_path", "weightpath", "weightformat",
        "backend_type", "sampler_type", "embeddingtables", "layers",
        "vocabsize", "embeddim", "precision", "thread_num",
    )
    private val PROMPT_HINTS = listOf("system_prompt", "systemprompt", "prompt")

    fun inspect(
        container: String,
        path: String,
        declaredSize: Long?,
        content: String,
        includeSensitive: Boolean,
    ): ConfigArtifact? {
        if (declaredSize != null && declaredSize > 2L * 1024 * 1024) return null
        val normalized = content.trim()
        if (normalized.isEmpty()) return null

        val modelFields = linkedSetOf<String>()
        val promptFields = mutableListOf<PromptEvidence>()
        var llmCandidate = false
        var referencesModel = false
        var embeddedModel = false

        try {
            val root = JsonParser.parseString(normalized)
            walkJson(root, "$", modelFields, promptFields, includeSensitive, 0) { key, element ->
                if (key in MODEL_REFERENCE_KEYS) {
                    referencesModel = true
                    if (key in LLM_REFERENCE_KEYS || containsLlmName(element)) {
                        llmCandidate = true
                    }
                }
                if (key in INLINE_MODEL_CONTAINERS && containsInlineWeights(element)) {
                    embeddedModel = true
                }
            }
        } catch (_: Exception) {
            // Key-value text configurations are still useful evidence.
            Regex(
                """(?im)^\s*"?([A-Za-z0-9_.-]*(?:llm|model|mnn|weight|embedding|intent|prompt)[A-Za-z0-9_.-]*)"?\s*[:=]\s*(.+?)\s*;?\s*$"""
            ).findAll(normalized).take(100).forEach { match ->
                val key = match.groupValues[1].lowercase()
                modelFields += key
                val value = match.groupValues[2].trim().removeSurrounding("\"")
                if (PROMPT_HINTS.any(key::contains)) {
                    promptFields += promptEvidence(key, value, includeSensitive)
                }
                if (key in MODEL_REFERENCE_KEYS) {
                    referencesModel = true
                    if (key in LLM_REFERENCE_KEYS || containsLlmName(value)) {
                        llmCandidate = true
                    }
                }
            }
        }

        val meaningful = referencesModel || embeddedModel || promptFields.isNotEmpty()
        if (!meaningful) return null

        return ConfigArtifact(
            container = container,
            path = path,
            sizeBytes = declaredSize,
            sha256 = sha256(content.toByteArray(Charsets.UTF_8)),
            llmCandidate = llmCandidate,
            referencesModel = referencesModel,
            embeddedModel = embeddedModel,
            modelFields = modelFields.sorted(),
            promptFields = promptFields,
        )
    }

    private fun walkJson(
        element: JsonElement,
        path: String,
        modelFields: MutableSet<String>,
        promptFields: MutableList<PromptEvidence>,
        includeSensitive: Boolean,
        depth: Int,
        onModelKey: (String, JsonElement) -> Unit,
    ) {
        if (depth > 12) return
        when (element) {
            is JsonObject -> {
                for ((key, value) in element.entrySet()) {
                    val lower = key.lowercase()
                    val fieldPath = "$path.$key"
                    if (lower in MODEL_KEYS || lower.contains("model") || lower.contains("weight")) {
                        modelFields += fieldPath
                        onModelKey(lower, value)
                    }
                    if (PROMPT_HINTS.any(lower::contains) && value.isJsonPrimitive &&
                        value.asJsonPrimitive.isString
                    ) {
                        promptFields += promptEvidence(fieldPath, value.asString, includeSensitive)
                    }
                    walkJson(
                        value, fieldPath, modelFields, promptFields, includeSensitive, depth + 1, onModelKey
                    )
                }
            }
            is JsonArray -> element.forEachIndexed { index, child ->
                walkJson(
                    child, "$path[$index]", modelFields, promptFields, includeSensitive, depth + 1, onModelKey
                )
            }
            else -> Unit
        }
    }

    private fun containsInlineWeights(layer: JsonElement): Boolean {
        return when (layer) {
            is JsonObject -> layer.entrySet().any { (key, value) ->
                key.lowercase() in INLINE_WEIGHT_KEYS ||
                    (key.lowercase() in INLINE_MODEL_CONTAINERS && containsInlineWeights(value))
            }
            is JsonArray -> layer.any(::containsInlineWeights)
            else -> false
        }
    }

    private fun promptEvidence(
        field: String,
        value: String,
        includeSensitive: Boolean,
    ): PromptEvidence = PromptEvidence(
        field = field,
        valueLength = value.length,
        valueSha256 = sha256(value.toByteArray(Charsets.UTF_8)),
        revealedText = value.takeIf { includeSensitive },
    )

    private val MODEL_REFERENCE_KEYS = setOf(
        "llm_model", "llm_weight", "model", "model_path", "modelpath", "weight_path", "weightpath",
    )
    private val LLM_REFERENCE_KEYS = setOf("llm_model", "llm_weight")
    private val INLINE_MODEL_CONTAINERS = setOf(
        "layers", "embeddingtables", "weights",
    )
    private val INLINE_WEIGHT_KEYS = setOf(
        "weight", "weight_ih", "weight_hh", "embeddingtables",
    )

    private fun containsLlmName(element: JsonElement): Boolean {
        if (!element.isJsonPrimitive || !element.asJsonPrimitive.isString) return false
        return containsLlmName(element.asString)
    }

    private fun containsLlmName(value: String): Boolean {
        val lower = value.lowercase()
        return listOf("qwen", "llama", "gemma", "mistral", "gguf", "llm").any(lower::contains)
    }
}
