package swurg.gui;

import burp.api.montoya.MontoyaApi;
import java.util.List;
import java.util.concurrent.ExecutorService;
import javax.swing.JTabbedPane;
import swurg.gui.tables.ParserTableModel;
import swurg.parameters.ParameterReplacements;

public final class ExtensionTabs extends JTabbedPane {
    private final ParserPanel parserPanel;

    public ExtensionTabs(MontoyaApi api, ExecutorService loader, ParameterReplacements replacements) {
        var model = new ParserTableModel();
        parserPanel = new ParserPanel(api, model, loader);
        var parametersPanel = new ParametersPanel(api.userInterface().swingUtils(), replacements);

        addTab("Parser", parserPanel);
        addTab("About", new AboutPanel(api.logging()));

        model.addTableModelListener(event -> {
            parametersPanel.setRequests(model.entries());
            if (model.getRowCount() == 0) {
                remove(parametersPanel);
            } else if (indexOfComponent(parametersPanel) == -1) {
                insertTab("Parameters", null, parametersPanel, null, 1);
            }
        });
    }

    public void loadResources(List<String> resources) {
        parserPanel.loadResources(resources);
    }
}
