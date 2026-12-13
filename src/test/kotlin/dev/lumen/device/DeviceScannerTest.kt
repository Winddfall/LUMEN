package dev.lumen.device

import dev.lumen.DeviceInfo
import dev.lumen.PackageRecord
import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class DeviceScannerTest {
    @Test
    fun `deep scan keeps APK results with their packages when a transfer fails`() {
        val directory = Files.createTempDirectory("lumen-pull-test-").toFile()
        try {
            val fixture = directory.resolve("fixture.apk")
            ZipOutputStream(fixture.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write("dex\n035\u0000llama_decode\u0000llm_model\u0000".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/tiny.gguf"))
                zip.write("GGUF".toByteArray() + ByteArray(512))
                zip.closeEntry()
            }
            val pullLog = directory.resolve("pulls")
            val script = directory.resolve("adb")
            script.writeText(
                """
                #!/bin/sh
                case "${'$'}3" in
                  push) exit 0 ;;
                  pull)
                    printf '%s\n' "${'$'}5" >> ${shellQuote(pullLog.path)}
                    cp ${shellQuote(fixture.path)} "${'$'}5"
                    [ "${'$'}4" != /a/missing.apk ]
                    exit ${'$'}?
                    ;;
                  shell)
                    case "${'$'}4" in
                      sh\ *)
                        printf 'K\tcom.example.a\t/a/base.apk\nK\tcom.example.a\t/a/missing.apk\nD\tcom.example.a\n'
                        printf 'K\tcom.example.b\t/b/split.apk\nD\tcom.example.b\n#DONE\n'
                        ;;
                    esac
                    exit 0
                    ;;
                esac
                exit 2
                """.trimIndent() + "\n"
            )
            script.setExecutable(true)

            val scanner = DeviceScanner(Adb(script.absolutePath))
            val device = DeviceInfo("serial", "device", "", "", "", "", "", "", "", "")
            val packages = listOf(
                PackageRecord("com.example.a", "/a/base.apk", null, null, false),
                PackageRecord("com.example.b", "/b/split.apk", null, null, false),
            )
            val progress = mutableListOf<ScanProgress>()
            val result = scanner.scan(device, packages, includeSensitive = false) { progress += it }

            assertEquals(packages.map { it.packageName }, progress.filter { it.phase == "deep" }.map { it.packageName })
            val first = result.apps.single { it.packageName == "com.example.a" }
            assertEquals("base.apk!/classes.dex", first.binaryEvidence.single().path)
            assertEquals(2, assertNotNull(first.coverage).binariesScanned)
            assertTrue(first.warnings.single().endsWith("/a/missing.apk"))
            val second = result.apps.single { it.packageName == "com.example.b" }
            assertEquals("split.apk!/classes.dex", second.binaryEvidence.single().path)
            assertTrue(second.warnings.isEmpty())
            assertEquals(packages.map { it.packageName }.toSet(), result.completedPackages)
            val pulledFiles = pullLog.readLines().map(::File)
            assertEquals(3, pulledFiles.size)
            assertTrue(pulledFiles.none { it.exists() })
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun `falls back when modern package listing flags are unsupported`() {
        val directory = Files.createTempDirectory("lumen-fake-adb-").toFile()
        val script = directory.resolve("adb")
        script.writeText(
            """
            #!/bin/sh
            case "${'$'}4" in
              "command -v unzip")
                echo "/system/bin/unzip"
                exit 0
                ;;
              "pm list packages -f -U --show-versioncode")
                echo "Error: unknown option -U" >&2
                exit 1
                ;;
              "pm list packages -f")
                echo "package:/data/app/base.apk=com.example.app"
                echo "package:/system/app/Example/Example.apk=com.example.system"
                exit 0
                ;;
            esac
            exit 2
            """.trimIndent() + "\n"
        )
        script.setExecutable(true)

        val scanner = DeviceScanner(Adb(script.absolutePath))
        val packages = scanner.listPackages("serial")

        assertEquals(2, packages.size)
        assertEquals("com.example.app", packages.first().packageName)
        assertEquals(null, packages.first().versionCode)
        assertEquals(true, packages.last().isSystem)
        assertEquals(true, scanner.canReadApkEntries("serial"))
    }

    @Test
    fun `deep scan skips pulling resource-only split APKs`() {
        val directory = Files.createTempDirectory("lumen-skip-split-test-").toFile()
        try {
            val fixture = directory.resolve("fixture.apk")
            ZipOutputStream(fixture.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write("dex\n035\u0000llama_decode\u0000llm_model\u0000".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/tiny.gguf"))
                zip.write("GGUF".toByteArray() + ByteArray(512))
                zip.closeEntry()
            }
            val pullLog = directory.resolve("pulls")
            val script = directory.resolve("adb")
            script.writeText(
                """
                #!/bin/sh
                case "${'$'}3" in
                  push) exit 0 ;;
                  pull)
                    printf '%s\n' "${'$'}4" >> ${shellQuote(pullLog.path)}
                    cp ${shellQuote(fixture.path)} "${'$'}5"
                    exit 0
                    ;;
                  shell)
                    case "${'$'}4" in
                      sh\ *)
                        printf 'K\tcom.example.app\t/a/base.apk\n'
                        printf 'K\tcom.example.app\t/a/split_config.xxhdpi.apk\n'
                        printf 'S\tcom.example.app\t/a/split_config.xxhdpi.apk\n'
                        printf 'D\tcom.example.app\n#DONE\n'
                        ;;
                    esac
                    exit 0
                    ;;
                esac
                exit 2
                """.trimIndent() + "\n"
            )
            script.setExecutable(true)

            val scanner = DeviceScanner(Adb(script.absolutePath))
            val device = DeviceInfo("serial", "device", "", "", "", "", "", "", "", "")
            val packages = listOf(PackageRecord("com.example.app", "/a/base.apk", null, null, false))
            val result = scanner.scan(device, packages, includeSensitive = false)

            assertEquals(listOf("/a/base.apk"), pullLog.readLines())
            val app = result.apps.single()
            assertEquals(listOf("/a/base.apk", "/a/split_config.xxhdpi.apk"), app.apkPaths)
            assertTrue(assertNotNull(app.coverage).notes.any { it.contains("已跳过 1 个纯资源 split APK") })
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun `batch reads external config candidates in one adb shell call`() {
        val directory = Files.createTempDirectory("lumen-batch-cfg-test-").toFile()
        try {
            val cfgOk = directory.resolve("llm_config.json").apply {
                writeText("""{"llm_model": "qwen25.mnn", "system_prompt": "hello"}""")
            }
            val cfgMissing = directory.resolve("missing_llm.json")
            val pushedCfgScript = directory.resolve("pushed_cfg.sh")
            val cfgShellCalls = directory.resolve("cfg_calls")
            val script = directory.resolve("adb")
            script.writeText(
                """
                #!/bin/sh
                case "${'$'}3" in
                  push)
                    case "${'$'}5" in
                      /data/local/tmp/lumen_cfg_*.sh)
                        cp "${'$'}4" ${shellQuote(pushedCfgScript.path)}
                        ;;
                    esac
                    exit 0
                    ;;
                  pull)
                    exit 1
                    ;;
                  shell)
                    case "${'$'}4" in
                      sh\ /data/local/tmp/lumen_scan_models_*.sh)
                        printf 'C\tcom.example.cfg\t%s\t%s\n' ${shellQuote(cfgOk.path)} ${cfgOk.length()}
                        printf 'C\tcom.example.cfg\t%s\t128\n' ${shellQuote(cfgMissing.path)}
                        printf 'D\tcom.example.cfg\n#DONE\n'
                        ;;
                      sh\ /data/local/tmp/lumen_cfg_*.sh)
                        printf '1\n' >> ${shellQuote(cfgShellCalls.path)}
                        sh ${shellQuote(pushedCfgScript.path)}
                        ;;
                    esac
                    exit 0
                    ;;
                esac
                exit 2
                """.trimIndent() + "\n"
            )
            script.setExecutable(true)

            val scanner = DeviceScanner(Adb(script.absolutePath))
            val device = DeviceInfo("serial", "device", "", "", "", "", "", "", "", "")
            val packages = listOf(PackageRecord("com.example.cfg", "/a/base.apk", null, null, false))
            val result = scanner.scan(device, packages, includeSensitive = false)

            assertEquals(1, cfgShellCalls.readLines().size)
            val app = result.apps.single()
            assertEquals(1, app.configArtifacts.size)
            assertEquals(cfgOk.path, app.configArtifacts.single().path)
            assertTrue(app.warnings.any { it.contains(cfgMissing.path) })
        } finally {
            directory.deleteRecursively()
        }
    }
}
