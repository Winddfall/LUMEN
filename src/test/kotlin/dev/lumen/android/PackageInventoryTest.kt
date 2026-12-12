package dev.lumen.android

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PackageInventoryTest {
    @Test
    fun `parses android 16 package lines`() {
        val output = """
            package:/data/app/~~uE87==/com.taobao.taobao-IJa0==/base.apk=com.taobao.taobao versionCode:864 uid:10320
            package:/system/app/SecIME/SecIME.apk=com.vivo.secime.service versionCode:810100 uid:10140
            package:/system/priv-app/DeviceAsWebcam/DeviceAsWebcam.apk=com.android.DeviceAsWebcam versionCode:36 uid:1000
        """.trimIndent()

        val packages = PackageInventory.parse(output)

        assertEquals(3, packages.size)
        val taobao = packages.first { it.packageName == "com.taobao.taobao" }
        assertEquals(864, taobao.versionCode)
        assertEquals(10320, taobao.uid)
        assertFalse(taobao.isSystem)
        assertTrue(packages.first { it.packageName == "com.vivo.secime.service" }.isSystem)
    }

    @Test
    fun `ignores malformed lines and de-duplicates packages`() {
        val output = """
            noise
            package:/data/app/com.example/base.apk=com.example versionCode:7 uid:10123
            package:/data/app/com.example/base.apk=com.example versionCode:7 uid:10123
        """.trimIndent()

        val packages = PackageInventory.parse(output)

        assertEquals(1, packages.size)
        assertEquals("com.example", packages.single().packageName)
    }
}
