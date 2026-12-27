package burp;

import static swurg.ExtensionInfo.NAME;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import java.util.concurrent.Executors;
import swurg.gui.ExtensionTabs;
import swurg.parameters.ParameterReplacements;

public final class OpenApiParserExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        var loader = Executors.newSingleThreadExecutor(
                Thread.ofPlatform().daemon().name(NAME + " loader").factory());
        api.extension().registerUnloadingHandler(loader::shutdownNow);

        var replacements = new ParameterReplacements();
        var tabs = new ExtensionTabs(api, loader, replacements);
        var ui = api.userInterface();
        ui.applyThemeToComponent(tabs);
        ui.registerSuiteTab(NAME, tabs);
        var logging = api.logging();
        logging.logToOutput("'%s' tab initialised".formatted(NAME));

        ui.registerContextMenuItemsProvider(new SendToParserMenuProvider(tabs::loadResources));
        logging.logToOutput("'Send to %s' option added to the context menu".formatted(NAME));

        api.http().registerHttpHandler(new ParameterReplacementHandler(replacements));
        logging.logToOutput("HTTP handler registered");
    }
}
