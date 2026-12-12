/*
 * Adapted from NOIR — Android leak audit.
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package dev.lumen.android

import dev.lumen.PackageMeta

object DumpsysParser {
    private val PACKAGE = Regex("""^  Package \[([^]]+)]""")
    private val SHARED_USER = Regex("""^sharedUser=SharedUserSetting\{[0-9a-f]+ ([^/]+)/""")
    private val SHARED = Regex("""^  SharedUser \[([^]]+)]""")
    private val PACKAGE_SETTING = Regex("""PackageSetting\{[0-9a-f]+ ([^/]+)/""")
    private val GRANTED = Regex("""^([A-Za-z0-9_.]+): granted=true(?:[,;].*)?$""")

    fun parse(text: String): Map<String, PackageMeta> {
        val packages = LinkedHashMap<String, MutableMeta>()
        val sharedPackages = HashMap<String, MutableList<String>>()
        val sharedPermissions = HashMap<String, MutableSet<String>>()
        val sharedAppIds = HashMap<String, String>()

        var currentPackage: MutableMeta? = null
        var currentShared: String? = null
        var inSharedSection = false

        for (line in text.lineSequence()) {
            if (line.startsWith("Shared users:")) {
                inSharedSection = true
                currentPackage = null
                currentShared = null
                continue
            }

            if (!inSharedSection) {
                PACKAGE.find(line)?.let { match ->
                    currentPackage = packages.getOrPut(match.groupValues[1]) { MutableMeta() }
                    return@let
                } ?: run {
                    val current = currentPackage ?: continue
                    val value = line.trim()
                    when {
                        (value.startsWith("appId=") || value.startsWith("userId=")) &&
                            current.appId.isEmpty() -> current.appId = value.substringAfter('=')
                        value.startsWith("versionCode=") && current.versionCode == null ->
                            current.versionCode = Regex("""versionCode=(\d+)""")
                                .find(value)
                                ?.groupValues
                                ?.get(1)
                                ?.toLongOrNull()
                        value.startsWith("flags=[") && current.flags.isEmpty() ->
                            current.flags = value
                        value.startsWith("installerPackageName=") && current.installer == null -> {
                            val installer = value.removePrefix("installerPackageName=")
                            current.installer = installer.takeUnless { it == "null" }
                        }
                        value.startsWith("sharedUser=") && current.sharedUser == null ->
                            current.sharedUser = SHARED_USER.find(value)?.groupValues?.get(1)
                        else -> GRANTED.find(value)?.let {
                            current.permissions += it.groupValues[1]
                        }
                    }
                }
                continue
            }

            SHARED.find(line)?.let { match ->
                currentShared = match.groupValues[1]
                sharedPackages.getOrPut(currentShared) { mutableListOf() }
                sharedPermissions.getOrPut(currentShared) { mutableSetOf() }
                continue
            }
            val shared = currentShared ?: continue
            val value = line.trim()
            if (value.startsWith("appId=")) {
                sharedAppIds[shared] = value.substringAfter('=')
            } else {
                PACKAGE_SETTING.find(value)?.let {
                    sharedPackages.getValue(shared) += it.groupValues[1]
                }
                GRANTED.find(value)?.let {
                    sharedPermissions.getValue(shared) += it.groupValues[1]
                }
            }
        }

        sharedPackages.forEach { (shared, members) ->
            val permissions = sharedPermissions[shared].orEmpty()
            val appId = sharedAppIds[shared]
            members.forEach { pkg ->
                val entry = packages.getOrPut(pkg) { MutableMeta() }
                entry.permissions += permissions
                if (entry.appId.isEmpty() && appId != null) entry.appId = appId
                if (entry.flags.isEmpty() && appId == "1000") entry.flags = "SYSTEM"
                if (entry.sharedUser == null) entry.sharedUser = shared
            }
        }

        return packages.mapValues { (_, value) ->
            PackageMeta(
                flags = value.flags,
                appId = value.appId,
                versionCode = value.versionCode,
                installer = value.installer,
                permissions = value.permissions,
                sharedUser = value.sharedUser,
            )
        }
    }

    private class MutableMeta {
        var flags: String = ""
        var appId: String = ""
        var versionCode: Long? = null
        var installer: String? = null
        var sharedUser: String? = null
        val permissions: MutableSet<String> = linkedSetOf()
    }
}
