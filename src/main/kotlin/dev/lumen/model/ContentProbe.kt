package dev.lumen.model

/**
 * Identifies files by their leading bytes instead of their names. Apps that
 * download models on demand often store them as extension-less blobs,
 * `.zip`/`.dat` archives, or renamed weights.
 */
object ContentProbe {
    const val HEADER_BYTES = 64

    enum class Kind(val label: String, val isModel: Boolean, val isArchive: Boolean = false, val isCode: Boolean = false) {
        GGUF("GGUF 权重", true),
        GGML("GGML 权重", true),
        SAFETENSORS("Safetensors 权重", true),
        TFLITE("TFLite FlatBuffer", true),
        EXECUTORCH("ExecuTorch .pte", true),
        ZIP("ZIP 压缩包", false, isArchive = true),
        GZIP("GZIP 压缩包", false, isArchive = true),
        SEVEN_ZIP("7z 压缩包", false, isArchive = true),
        XZ("XZ 压缩包", false, isArchive = true),
        MACHO("Mach-O 可执行代码", false, isCode = true),
        ELF("ELF 可执行代码", false, isCode = true),
        SQLITE("SQLite 数据库", false),
        BPLIST("二进制 plist", false),
    }

    fun identify(header: ByteArray): Kind? {
        if (header.size < 4) return null
        fun at(offset: Int, vararg bytes: Int): Boolean =
            header.size >= offset + bytes.size &&
                bytes.indices.all { (header[offset + it].toInt() and 0xFF) == bytes[it] }
        fun ascii(offset: Int, text: String): Boolean = at(offset, *text.map { it.code }.toIntArray())

        return when {
            ascii(0, "GGUF") -> Kind.GGUF
            ascii(0, "lmgg") || ascii(0, "ggml") || ascii(0, "fmgg") || ascii(0, "tjgg") || ascii(0, "algg") -> Kind.GGML
            ascii(4, "TFL3") -> Kind.TFLITE
            ascii(4, "ET12") || ascii(4, "ET1") -> Kind.EXECUTORCH
            at(0, 0x50, 0x4B, 0x03, 0x04) || at(0, 0x50, 0x4B, 0x05, 0x06) -> Kind.ZIP
            at(0, 0x1F, 0x8B) -> Kind.GZIP
            at(0, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C) -> Kind.SEVEN_ZIP
            at(0, 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00) -> Kind.XZ
            at(0, 0xCF, 0xFA, 0xED, 0xFE) || at(0, 0xCE, 0xFA, 0xED, 0xFE) ||
                at(0, 0xCA, 0xFE, 0xBA, 0xBE) -> Kind.MACHO
            at(0, 0x7F, 0x45, 0x4C, 0x46) -> Kind.ELF
            ascii(0, "SQLite format 3") -> Kind.SQLITE
            ascii(0, "bplist0") -> Kind.BPLIST
            isSafetensors(header) -> Kind.SAFETENSORS
            else -> null
        }
    }

    /**
     * Detects common media, font, and compiled Android resource formats by magic
     * bytes so extension-less or misnamed assets are not pushed through full string
     * scanning.
     */
    fun isSkippableResource(header: ByteArray): Boolean {
        if (header.size < 4) return false
        fun at(offset: Int, vararg bytes: Int): Boolean =
            header.size >= offset + bytes.size &&
                bytes.indices.all { (header[offset + it].toInt() and 0xFF) == bytes[it] }
        fun ascii(offset: Int, text: String): Boolean = at(offset, *text.map { it.code }.toIntArray())

        return when {
            // Images: PNG, JPEG, GIF, WebP
            at(0, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) -> true
            at(0, 0xFF, 0xD8, 0xFF) -> true
            ascii(0, "GIF87a") || ascii(0, "GIF89a") -> true
            ascii(0, "RIFF") && (ascii(8, "WEBP") || ascii(8, "WAVE") || ascii(8, "AVI ")) -> true
            // Video / Audio: ISO BMFF (MP4, MOV, M4V, M4A, HEIC, AVIF), WebM/MKV, OGG, FLAC, MP3
            ascii(4, "ftyp") -> true
            at(0, 0x1A, 0x45, 0xDF, 0xA3) -> true
            ascii(0, "OggS") -> true
            ascii(0, "fLaC") -> true
            ascii(0, "ID3") -> true
            // Fonts & Documents: TTF/OTF/WOFF/WOFF2/PDF
            at(0, 0x00, 0x01, 0x00, 0x00) -> true
            ascii(0, "OTTO") || ascii(0, "wOFF") || ascii(0, "wOF2") || ascii(0, "ttcf") -> true
            ascii(0, "%PDF-") -> true
            // Compiled Android binary XML (RES_XML_TYPE) & resource table (RES_TABLE_TYPE)
            at(0, 0x03, 0x00, 0x08, 0x00) -> true
            at(0, 0x02, 0x00, 0x0C, 0x00) -> true
            else -> false
        }
    }

    /** Safetensors: little-endian u64 JSON header length followed by `{"`. */
    private fun isSafetensors(header: ByteArray): Boolean {
        if (header.size < 10) return false
        var length = 0L
        for (index in 7 downTo 0) length = (length shl 8) or (header[index].toLong() and 0xFF)
        return length in 2..(100L * 1024 * 1024) &&
            header[8] == '{'.code.toByte() && header[9] == '"'.code.toByte()
    }

    /** Archive entry names that indicate a packaged model. */
    fun isModelEntry(name: String): Boolean {
        val lower = name.lowercase()
        return listOf(
            ".mnn", ".weight", ".gguf", ".ggml", ".safetensors", ".onnx", ".tflite", ".pte",
            ".mlmodel", ".mlmodelc/", "tokenizer", "llm_config", "config.json", "embeddings_bf16",
            "_lora", "lora.", "_prompt.txt",
        ).any(lower::contains)
    }
}
