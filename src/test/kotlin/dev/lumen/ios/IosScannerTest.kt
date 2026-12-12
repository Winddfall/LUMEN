package dev.lumen.ios

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class IosScannerTest {
    @Test
    fun `parses bundle data model runtime and config evidence`() {
        val pkg = "com.example.chat"
        val remote = object : IosRemote {
            override val targetLabel: String = "root@127.0.0.1:2222"

            override fun exec(script: String, timeoutSec: Long): SshResult = when {
                script.contains("ProductVersion") -> SshResult(
                    0,
                    """
                    PLUTIL	ready
                    VERSION	18.5
                    BUILD	22F76
                    MODEL	iPad7,11
                    ARCH	arm64
                    UID	0
                    DATA	readable
                    """.trimIndent() + "\n",
                )
                script.contains("scan_root") -> SshResult(
                    0,
                    """
                    A	$pkg	42	no	/var/containers/Bundle/Application/UUID/Chat.app
                    D	$pkg	/var/mobile/Containers/Data/Application/DATA-UUID
                    M	$pkg	BUNDLE	5000000	/var/containers/Bundle/Application/UUID/Chat.app/qwen-0.5b.mnn.weight
                    M	$pkg	BUNDLE	0	/var/containers/Bundle/Application/UUID/Chat.app/Vision.mlmodelc
                    R	$pkg	BUNDLE	/var/containers/Bundle/Application/UUID/Chat.app/Frameworks/libmnn.dylib
                    W	$pkg	DATA	/var/mobile/Containers/Data/Application/DATA-UUID/Library/MNNRTModels
                    C	$pkg	DATA	100	/var/mobile/Containers/Data/Application/DATA-UUID/Library/llm_config.json
                    #DONE
                    """.trimIndent() + "\n",
                )
                script.startsWith("head -c") -> SshResult(
                    0,
                    """{"llm_model":"qwen-0.5b.mnn.weight","system_prompt":"private local prompt"}""",
                )
                else -> SshResult(1, "unexpected command")
            }
        }

        val result = IosScanner(remote).scan(includeSensitive = false)

        assertEquals("iOS", result.device.platform)
        assertEquals("iPad7,11", result.device.model)
        assertEquals(setOf(pkg), result.completedPackages)
        val app = result.apps.single()
        assertEquals(42, app.versionCode)
        assertTrue(app.hasLlmEvidence)
        assertTrue(app.modelArtifacts.any { it.format == "MNN" })
        assertTrue(app.modelArtifacts.any { it.format == "Core ML" })
        assertTrue(app.runtimeArtifacts.any { it.family == "MNN" })
        assertTrue(app.weakClues.any { it.path.endsWith("/MNNRTModels") })
        assertEquals(1, app.configArtifacts.size)
        assertEquals(1, app.configArtifacts.single().promptFields.size)
        assertEquals(null, app.configArtifacts.single().promptFields.single().revealedText)
    }

    @Test
    fun `device scan script passes posix shell syntax check`() {
        val remote = object : IosRemote {
            override val targetLabel: String = "root@127.0.0.1:2222"
            override fun exec(script: String, timeoutSec: Long): SshResult = SshResult(1, "")
        }
        val scriptFile = Files.createTempFile("lumen-ios-scan-", ".sh").toFile()
        scriptFile.writeText(IosScanner(remote).scanScriptForTesting())
        val process = ProcessBuilder("/bin/sh", "-n", scriptFile.absolutePath)
            .redirectErrorStream(true)
            .start()
        val output = process.inputStream.bufferedReader().readText()

        assertEquals(0, process.waitFor(), output)
        scriptFile.delete()
    }

    @Test
    fun `rejects a non root ssh session`() {
        val remote = object : IosRemote {
            override val targetLabel: String = "mobile@127.0.0.1:2222"
            override fun exec(script: String, timeoutSec: Long): SshResult = SshResult(
                0,
                """
                PLUTIL	ready
                VERSION	18.5
                BUILD	22F76
                MODEL	iPad7,11
                ARCH	arm64
                UID	501
                DATA	readable
                """.trimIndent() + "\n",
            )
        }

        val error = assertFailsWith<IosSshException> {
            IosScanner(remote).inspectDevice()
        }
        assertTrue(error.message.contains("不是 root"))
    }

    @Test
    fun `binary plist config is converted to json before inspection`() {
        val pkg = "com.example.llm"
        var sawPlistConversion = false
        val remote = object : IosRemote {
            override val targetLabel: String = "root@127.0.0.1:2222"

            override fun exec(script: String, timeoutSec: Long): SshResult = when {
                script.contains("ProductVersion") -> SshResult(
                    0,
                    """
                    PLUTIL	ready
                    VERSION	18.5
                    BUILD	22F76
                    MODEL	iPad7,11
                    ARCH	arm64
                    UID	0
                    DATA	readable
                    """.trimIndent() + "\n",
                )
                script.contains("scan_root") -> SshResult(
                    0,
                    """
                    A	$pkg	9	no	/var/containers/Bundle/Application/UUID/App.app
                    D	$pkg	/var/mobile/Containers/Data/Application/DATA-UUID
                    C	$pkg	DATA	100	/var/mobile/Containers/Data/Application/DATA-UUID/Library/llm.plist
                    #DONE
                    """.trimIndent() + "\n",
                )
                script.startsWith("plutil -show") -> {
                    sawPlistConversion = true
                    SshResult(
                        0,
                        """
                        {
                            llm_model = "qwen-0.5b.gguf";
                            system_prompt = "secret";
                        }
                        """.trimIndent(),
                    )
                }
                else -> SshResult(1, "unexpected command")
            }
        }

        val result = IosScanner(remote).scan(includeSensitive = false, packageName = pkg)
        val app = result.apps.single()

        assertTrue(sawPlistConversion)
        assertTrue(app.hasLlmEvidence)
        assertEquals(1, app.configArtifacts.size)
        assertEquals(null, app.configArtifacts.single().promptFields.single().revealedText)
    }
}
