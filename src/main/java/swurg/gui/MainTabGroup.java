package swurg.gui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpHandler;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JTabbedPane;
import lombok.Getter;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.gui.views.AboutPanel;
import swurg.gui.views.ParametersPanel;
import swurg.gui.views.ParserPanel;

public final class MainTabGroup extends JTabbedPane {
    @Getter
    private final Consumer<List<String>> resourceLoader;

    @Getter
    private final HttpHandler httpHandler;

    public MainTabGroup(MontoyaApi montoyaApi) {
        ParserTableModel model = new ParserTableModel();
        ParserPanel parserPanel = new ParserPanel(montoyaApi, model);
        ParametersPanel parametersPanel = new ParametersPanel(montoyaApi);
        resourceLoader = parserPanel::loadResources;
        httpHandler = parametersPanel;

        addTab("Parser", parserPanel);
        addTab("About", new AboutPanel(montoyaApi));

        model.addTableModelListener(event -> {
            parametersPanel.setRequests(model.entries());
            if (model.getRowCount() == 0) {
                remove(parametersPanel);
            } else if (indexOfComponent(parametersPanel) == -1) {
                insertTab("Parameters", null, parametersPanel, null, 1);
            }
        });
    }
}
