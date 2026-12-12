package dev.lumen.model

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ConfigInspectorTest {
    @Test
    fun `detects inline gru model and hashes prompt without exposing it`() {
        val json = """
            {
              "inputSize": "-1,7",
              "layers": [
                {
                  "layerName": "embedding",
                  "embeddingTables": [{"vocabSize": "65", "embedDim": "16", "weight": "AA=="}],
                  "weightFormat": "binary"
                }
              ],
              "system_prompt": "private shopping recommendation instructions"
            }
        """.trimIndent()

        val result = ConfigInspector.inspect(
            container = "external-storage",
            path = "/cache/llm_intention_timing.json",
            declaredSize = json.length.toLong(),
            content = json,
            includeSensitive = false,
        )

        val artifact = assertNotNull(result)
        assertFalse(artifact.llmCandidate)
        assertFalse(artifact.referencesModel)
        assertTrue(artifact.embeddedModel)
        assertEquals(1, artifact.promptFields.size)
        assertNull(artifact.promptFields.single().revealedText)
        assertEquals(44, artifact.promptFields.single().valueLength)
    }

    @Test
    fun `prompt preview is only present with explicit opt in`() {
        val prompt = "private prompt ".repeat(30).trim()
        val json = """{"systemPrompt":"$prompt"}"""

        val result = ConfigInspector.inspect(
            container = "external-storage",
            path = "/cache/model.json",
            declaredSize = json.length.toLong(),
            content = json,
            includeSensitive = true,
        )

        assertEquals(prompt, result?.promptFields?.single()?.revealedText)
    }

    @Test
    fun `benign model version metadata does not become an embedded model`() {
        val result = ConfigInspector.inspect(
            container = "external-storage",
            path = "/cache/model_info.json",
            declaredSize = 200,
            content = """{"model_version":"v3","feature_flags":[]}""",
            includeSensitive = false,
        )

        assertNull(result)
    }

    @Test
    fun `model path reference is not mislabeled as embedded weights`() {
        val json = """{"llm_model":"llm.mnn","llm_weight":"llm.mnn.weight"}"""

        val result = ConfigInspector.inspect(
            container = "external-storage",
            path = "/cache/config.json",
            declaredSize = json.length.toLong(),
            content = json,
            includeSensitive = false,
        )

        val artifact = assertNotNull(result)
        assertTrue(artifact.llmCandidate)
        assertTrue(artifact.referencesModel)
        assertFalse(artifact.embeddedModel)
    }
}
