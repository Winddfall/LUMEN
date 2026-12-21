package dev.lumen.model

import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ApkScanCacheTest {
    private val directory = Files.createTempDirectory("lumen-apk-cache-").toFile()
    private val key = ApkScanCache.Key("com.example.app", 42L, "/a/base.apk", 1024L, 123L, preferChinese = true)

    @AfterTest
    fun cleanUp() {
        directory.deleteRecursively()
    }

    @Test
    fun `a v1 result with a missing label is ignored and can be replaced`() {
        val cache = ApkScanCache(directory)
        directory.resolve("${key.digest()}.json").writeText("""{"schemaVersion":1,"displayName":null}""")
        assertNull(cache.get(key))

        val updated = ApkScanCache.Entry(displayName = "示例应用", files = 3)
        cache.put(key, updated)
        assertEquals(updated, ApkScanCache(directory).get(key))
    }

    @Test
    fun `label preferences stay separate across scans of the same APK`() {
        val cache = ApkScanCache(directory)
        val other = key.copy(preferChinese = false)
        cache.put(key, ApkScanCache.Entry(displayName = "示例应用"))
        assertNull(cache.get(other))
        cache.put(other, ApkScanCache.Entry(displayName = "Example"))

        val reopened = ApkScanCache(directory)
        assertEquals("示例应用", reopened.get(key)?.displayName)
        assertEquals("Example", reopened.get(other)?.displayName)
    }
}
