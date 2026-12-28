package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Registration
import burp.api.montoya.ui.UserInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.swing.Swing
import swurg.EXTENSION_NAME
import swurg.EXTENSION_VERSION
import swurg.checkBurpVersion
import swurg.parameters.replacement.ParameterReplacementHandler
import swurg.parameters.replacement.ParameterReplacements
import swurg.parser.SendToParserAction
import swurg.ui.ExtensionTabs

class OpenApiParserExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        val extension = api.extension()
        extension.setName(EXTENSION_NAME)
        val logging = api.logging()
        val lifetime = Job()
        val registrations = ArrayDeque<Registration>()

        fun registerSendToParser(
            ui: UserInterface,
            action: SendToParserAction,
        ) {
            registrations += ui.registerContextMenuItemsProvider(action)
            try {
                registrations += ui.registerHotKeyHandler(action, action)
            } catch (e: Exception) {
                logging.logToError("Could not register ${action.hotkey()}. Use the context menu instead.", e)
            }
        }

        fun unload() {
            lifetime.cancel()
            while (registrations.isNotEmpty()) {
                val registration = registrations.removeLast()
                try {
                    if (registration.isRegistered) registration.deregister()
                } catch (e: Exception) {
                    logging.logToError("Failed to deregister a Burp component", e)
                }
            }
        }

        try {
            checkBurpVersion(api.burpSuite().version())
            registrations += extension.registerUnloadingHandler(::unload)
            val replacements = ParameterReplacements()
            val ui = api.userInterface()
            // Burp's synchronous entry point can run off the Swing event thread.
            val tabs = runBlocking(Dispatchers.Swing.immediate) { ExtensionTabs(api, lifetime, replacements) }
            registrations += ui.registerSuiteTab(EXTENSION_NAME, tabs)
            registerSendToParser(ui, SendToParserAction(tabs::loadResources))
            registrations += api.http().registerHttpHandler(ParameterReplacementHandler(replacements, logging))
            logging.logToOutput("$EXTENSION_NAME $EXTENSION_VERSION loaded.")
        } catch (failure: Throwable) {
            unload()
            // Burp records the rethrown exception in the extension's Errors tab.
            logging.raiseErrorEvent("$EXTENSION_NAME could not start. See the extension's Errors tab.")
            throw failure
        }
    }
}
