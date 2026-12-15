package dev.lumen.cli

import dev.lumen.DeviceInfo
import dev.lumen.ios.IosSshException
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IosSetupTest {
    private fun baseOptions(
        host: String = "127.0.0.1",
        port: Int = 2222,
        identity: String? = null,
    ) = Options(
        command = "ios:setup",
        serial = null,
        output = File("lumen-out"),
        packageName = null,
        includeSystem = false,
        iosHost = host,
        iosPort = port,
        iosUser = "root",
        iosIdentity = identity,
        iosKnownHosts = null,
        yes = false,
        noCache = false,
        positionals = emptyList(),
    )

    @Test
    fun `loopback detection covers localhost variants`() {
        assertTrue(isLoopbackHost("127.0.0.1"))
        assertTrue(isLoopbackHost("localhost"))
        assertTrue(isLoopbackHost("::1"))
        assertFalse(isLoopbackHost("192.168.1.42"))
    }

    @Test
    fun `missing ssh stops before iproxy and tunnel checks`() {
        val snap = inspectIosEnvironment(
            options = baseOptions(),
            findSsh = { null },
            findIproxy = { null },
            probePort = { _, _ -> error("should not probe port when ssh is missing") },
        )
        assertEquals(IosSetupState.MISSING_SSH, snap.state)
    }

    @Test
    fun `missing iproxy blocks loopback usb setup`() {
        val snap = inspectIosEnvironment(
            options = baseOptions(host = "127.0.0.1"),
            findSsh = { "/usr/bin/ssh" },
            findIproxy = { null },
            probePort = { _, _ -> error("should not probe port when iproxy is missing") },
        )
        assertEquals(IosSetupState.MISSING_IPROXY, snap.state)
    }

    @Test
    fun `remote host does not require iproxy`() {
        val snap = inspectIosEnvironment(
            options = baseOptions(host = "192.168.1.42"),
            findSsh = { "/usr/bin/ssh" },
            findIproxy = { null },
            probePort = { _, _ -> false },
        )
        assertEquals(IosSetupState.TUNNEL_CLOSED, snap.state)
        assertFalse(snap.loopback)
    }

    @Test
    fun `closed tunnel reports TUNNEL_CLOSED`() {
        val snap = inspectIosEnvironment(
            options = baseOptions(),
            findSsh = { "/usr/bin/ssh" },
            findIproxy = { "/opt/homebrew/bin/iproxy" },
            probePort = { _, _ -> false },
        )
        assertEquals(IosSetupState.TUNNEL_CLOSED, snap.state)
        assertEquals(false, snap.tunnelOpen)
    }

    @Test
    fun `ssh auth failure classifies as AUTH_FAILED`() {
        val snap = inspectIosEnvironment(
            options = baseOptions(),
            findSsh = { "/usr/bin/ssh" },
            findIproxy = { "/opt/homebrew/bin/iproxy" },
            probePort = { _, _ -> true },
            probeDevice = {
                throw IosSshException(
                    "无法通过 SSH 读取 iOS 设备信息",
                    "SSH 认证失败（Permission denied (publickey)），请用 --identity 指定私钥。",
                )
            },
        )
        assertEquals(IosSetupState.AUTH_FAILED, snap.state)
    }

    @Test
    fun `ready device returns READY with device info`() {
        val device = DeviceInfo(
            serial = "ios-root@127.0.0.1:2222",
            state = "device",
            manufacturer = "Apple",
            brand = "Apple",
            model = "iPad7,11",
            product = "iOS/iPadOS",
            androidRelease = "18.3",
            sdk = "22D63",
            fingerprint = "jailbroken-over-ssh",
            abi = "arm64",
            platform = "iOS",
        )
        val snap = inspectIosEnvironment(
            options = baseOptions(),
            findSsh = { "/usr/bin/ssh" },
            findIproxy = { "/opt/homebrew/bin/iproxy" },
            probePort = { _, _ -> true },
            probeDevice = { device },
        )
        assertEquals(IosSetupState.READY, snap.state)
        assertEquals("iPad7,11", snap.device?.model)
    }
}
