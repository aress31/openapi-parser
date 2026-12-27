package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.swing.Swing
import swurg.EXTENSION_NAME
import swurg.gui.ExtensionTabs
import swurg.parameters.ParameterReplacements

class OpenApiParserExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        val loader = CoroutineScope(SupervisorJob() + Dispatchers.Swing.immediate + CoroutineName("$EXTENSION_NAME loader"))
        with(api.extension()) {
            setName(EXTENSION_NAME)
            registerUnloadingHandler { loader.cancel() }
        }

        val replacements = ParameterReplacements()
        val ui = api.userInterface()
        val log = api.logging()
        val tabs = ExtensionTabs(api, loader, replacements).also(ui::applyThemeToComponent)
        ui.registerSuiteTab(EXTENSION_NAME, tabs)
        log.logToOutput("'$EXTENSION_NAME' tab initialised")

        ui.registerContextMenuItemsProvider(SendToParserMenuProvider(tabs::loadResources))
        log.logToOutput("'Send to $EXTENSION_NAME' option added to the context menu")

        api.http().registerHttpHandler(ParameterReplacementHandler(replacements))
        log.logToOutput("HTTP handler registered")
    }
}
