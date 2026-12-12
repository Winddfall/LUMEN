package dev.lumen.android

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DumpsysParserTest {
    @Test
    fun `parses package flags installer and granted permissions`() {
        val text = """
            Packages:
              Package [com.example.app] (abc):
                userId=10123
                versionCode=42
                flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
                installerPackageName=com.android.vending
                requested permissions:
                  android.permission.WAKE_LOCK
                install permissions:
                  android.permission.WAKE_LOCK: granted=true
                  android.permission.RECEIVE_BOOT_COMPLETED: granted=true
        """.trimIndent()

        val meta = DumpsysParser.parse(text).getValue("com.example.app")

        assertEquals("10123", meta.appId)
        assertEquals(42, meta.versionCode)
        assertEquals("com.android.vending", meta.installer)
        assertTrue("android.permission.WAKE_LOCK" in meta.permissions)
        assertTrue("android.permission.RECEIVE_BOOT_COMPLETED" in meta.permissions)
    }

    @Test
    fun `merges shared user permissions back into package`() {
        val text = """
            Packages:
              Package [com.android.phone] (abc):
                userId=1000
            Shared users:
              SharedUser [android.uid.system] (def):
                appId=1000
                PackageSetting{aaa com.android.phone/system}
                android.permission.WAKE_LOCK: granted=true
                android.permission.RECEIVE_BOOT_COMPLETED: granted=true
        """.trimIndent()

        val meta = DumpsysParser.parse(text).getValue("com.android.phone")

        assertTrue("android.permission.WAKE_LOCK" in meta.permissions)
        assertEquals("android.uid.system", meta.sharedUser)
        assertTrue(meta.isSystem)
    }
}
