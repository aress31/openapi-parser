package swurg

import burp.api.montoya.core.Version

internal const val EXTENSION_NAME = "OpenAPI Parser"
internal const val EXTENSION_VERSION = "5.0"

// Montoya versions match Burp releases. The build is Implementation-Version in Burp's JAR.
private const val MINIMUM_BURP_VERSION = "2026.7"
private const val MINIMUM_BURP_BUILD = 51_091L

internal fun checkBurpVersion(version: Version) {
    val build = version.buildNumber()
    check(build >= MINIMUM_BURP_BUILD) {
        "$EXTENSION_NAME requires Burp Suite $MINIMUM_BURP_VERSION or later (build $MINIMUM_BURP_BUILD or higher). " +
            "Found $version (build $build)."
    }
}
