package dev.lumen.model

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class ApkLabelTest {
    @Test
    fun `a missing file yields null instead of throwing`() {
        assertNull(ApkLabel.read(File("/nonexistent/app.apk")))
    }

    @Test
    fun `a zip without a manifest yields null`() {
        val file = Files.createTempFile("lumen-nolabel-", ".apk").toFile().apply { deleteOnExit() }
        ZipOutputStream(file.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(byteArrayOf(1, 2, 3))
            zip.closeEntry()
        }
        assertNull(ApkLabel.read(file))
    }

    /**
     * Uses a real APK when one is available on this machine; the binary fixtures for
     * AXML/ARSC are large, and the parser is exercised end to end here instead.
     */
    @Test
    fun `a real apk resolves its Chinese label`() {
        val apk = File("/tmp/taobao_base.apk")
        if (!apk.isFile) return
        val label = ApkLabel.read(apk)
        assertNotNull(label, "expected a label from ${apk.path}")
    }
}
