package dev.lumen.android

import dev.lumen.PackageRecord

object PackageInventory {
    private val LINE = Regex(
        """^package:(.+)=([A-Za-z0-9_.]+)(?: versionCode:(\d+))?(?: uid:(\d+))?\s*$"""
    )
    private val SYSTEM_PREFIXES = listOf(
        "/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/apex/", "/oem/"
    )

    fun parse(output: String): List<PackageRecord> =
        output.lineSequence()
            .mapNotNull { line ->
                val match = LINE.find(line.trim()) ?: return@mapNotNull null
                val path = match.groupValues[1]
                val pkg = match.groupValues[2]
                PackageRecord(
                    packageName = pkg,
                    baseApkPath = path,
                    versionCode = match.groupValues[3].toLongOrNull(),
                    uid = match.groupValues[4].toLongOrNull(),
                    isSystem = SYSTEM_PREFIXES.any(path::startsWith) ||
                        match.groupValues[4].toLongOrNull() == 1000L,
                )
            }
            .distinctBy { it.packageName }
            .toList()
}
