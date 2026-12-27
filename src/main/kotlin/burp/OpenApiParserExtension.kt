package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Registration
import burp.api.montoya.core.Version
import kotlinx.coroutines.Job
import swurg.EXTENSION_NAME
import swurg.MINIMUM_BURP_BUILD
import swurg.MINIMUM_BURP_VERSION
import swurg.parameters.ParameterReplacementHandler
import swurg.parameters.ParameterReplacements
import swurg.parser.SendToParserMenuProvider
import swurg.ui.ExtensionTabs

class OpenApiParserExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        val extension = api.extension()
        extension.setName(EXTENSION_NAME)
        checkBurpVersion(api.burpSuite().version())

        val log = api.logging()
        val lifetime = Job()
        val registrations = ArrayDeque<Registration>()

        fun unload() {
            lifetime.cancel()
            while (registrations.isNotEmpty()) {
                val registration = registrations.removeLast()
                try {
                    if (registration.isRegistered) registration.deregister()
                } catch (e: Exception) {
                    log.logToError("Failed to deregister a Burp component", e)
                }
            }
        }

        try {
            registrations += extension.registerUnloadingHandler(::unload)
            val replacements = ParameterReplacements()
            val ui = api.userInterface()
            val tabs = ExtensionTabs(api, lifetime, replacements).also(ui::applyThemeToComponent)
            registrations += ui.registerSuiteTab(EXTENSION_NAME, tabs)
            log.logToOutput("'$EXTENSION_NAME' tab initialised")

            registrations += ui.registerContextMenuItemsProvider(SendToParserMenuProvider(tabs::loadResources))
            log.logToOutput("'Send to $EXTENSION_NAME' option added to the context menu")

            registrations += api.http().registerHttpHandler(ParameterReplacementHandler(replacements))
            log.logToOutput("HTTP handler registered")
        } catch (failure: Throwable) {
            unload()
            throw failure
        }
    }

    private fun checkBurpVersion(version: Version) {
        val build = version.buildNumber()
        check(build >= MINIMUM_BURP_BUILD) {
            "$EXTENSION_NAME requires Burp Suite $MINIMUM_BURP_VERSION or later (build $MINIMUM_BURP_BUILD or higher). " +
                "Found $version (build $build)."
        }
    }
}
