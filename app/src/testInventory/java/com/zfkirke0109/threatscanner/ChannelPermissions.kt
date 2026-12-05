package com.zfkirke0109.threatscanner

/**
 * What the inventory channel (issue 08.3) adds to the allowlist in [MergedManifestPermissionsTest]: visibility of
 * every app installed for this user, which Google Play reviews through its Permissions Declaration Form.
 */
object ChannelPermissions {
    val added: Set<String> = setOf("android.permission.QUERY_ALL_PACKAGES")
}
