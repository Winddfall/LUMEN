package dev.lumen.ios

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class IosSshTest {
    @Test
    fun `sends script to ssh stdin and captures stdout`() {
        val directory = Files.createTempDirectory("lumen-ios-ssh-").toFile()
        val fakeSsh = directory.resolve("ssh")
        fakeSsh.writeText(
            """
            #!/bin/sh
            script=${'$'}(cat)
            printf 'VERSION\t18.5\n'
            case "${'$'}script" in
              *"echo hello"*) printf 'RECEIVED\tscript\n' ;;
            esac
            """.trimIndent() + "\n"
        )
        fakeSsh.setExecutable(true)

        val transport = IosSsh(
            SshConfig(host = "127.0.0.1", port = 2222, user = "root"),
            sshBinary = fakeSsh.absolutePath,
        )
        val result = transport.exec("echo hello\n", timeoutSec = 10)

        assertTrue(result.ok, result.output)
        assertTrue(result.output.contains("VERSION\t18.5"))
        assertTrue(result.output.contains("RECEIVED\tscript"))
        assertEquals("root@127.0.0.1:2222", transport.targetLabel)
    }
}
