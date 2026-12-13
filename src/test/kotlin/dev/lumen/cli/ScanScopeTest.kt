package dev.lumen.cli

import dev.lumen.PackageRecord
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ScanScopeTest {
    private val sample = listOf(
        PackageRecord("com.example.user1", "/data/app/u1/base.apk", 1, 10100, isSystem = false),
        PackageRecord("com.example.user2", "/data/app/u2/base.apk", 2, 10101, isSystem = false),
        PackageRecord("com.android.systemui", "/system/priv-app/SystemUI/SystemUI.apk", 34, 1000, isSystem = true),
        PackageRecord("com.vendor.ai", "/product/app/VendorAI/VendorAI.apk", 10, 10050, isSystem = true),
    )

    @Test
    fun `default scan selects third-party apps only and reports skipped system count`() {
        val selection = selectScanPackages(sample, packageName = null, only = null, includeSystem = false)
        assertTrue(selection.thirdPartyOnly)
        assertEquals(2, selection.packages.size)
        assertEquals(2, selection.skippedSystemCount)
        assertEquals(listOf("com.example.user1", "com.example.user2"), selection.packages.map { it.packageName })
        assertEquals("2 个第三方应用", formatScanScope(selection))
    }

    @Test
    fun `all flag includes system apps and updates scope count`() {
        val selection = selectScanPackages(sample, packageName = null, only = null, includeSystem = true)
        assertFalse(selection.thirdPartyOnly)
        assertEquals(4, selection.packages.size)
        assertEquals(0, selection.skippedSystemCount)
        assertEquals("4 个应用", formatScanScope(selection))
    }

    @Test
    fun `explicit pkg or only regex still reaches system apps without --all`() {
        val byPkg = selectScanPackages(sample, packageName = "com.vendor.ai", only = null, includeSystem = false)
        assertFalse(byPkg.thirdPartyOnly)
        assertEquals(listOf("com.vendor.ai"), byPkg.packages.map { it.packageName })
        assertEquals("com.vendor.ai", formatScanScope(byPkg))

        val byRegex = selectScanPackages(sample, packageName = null, only = Regex("com\\.vendor\\..*"), includeSystem = false)
        assertFalse(byRegex.thirdPartyOnly)
        assertEquals(listOf("com.vendor.ai"), byRegex.packages.map { it.packageName })
    }
}
