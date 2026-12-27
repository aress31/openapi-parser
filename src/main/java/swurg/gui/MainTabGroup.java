package swurg.gui;

import burp.api.montoya.MontoyaApi;
import javax.swing.JTabbedPane;
import lombok.Getter;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.gui.views.AboutPanel;
import swurg.gui.views.ParametersPanel;
import swurg.gui.views.ParserPanel;

public final class MainTabGroup extends JTabbedPane {
    @Getter
    private final ParserPanel parserPanel;

    @Getter
    private final ParametersPanel parametersPanel;

    public MainTabGroup(MontoyaApi montoyaApi) {
        parserPanel = new ParserPanel(montoyaApi);
        parametersPanel = new ParametersPanel(montoyaApi);
        addTab("Parser", parserPanel);
        addTab("About", new AboutPanel(montoyaApi));

        ParserTableModel model = parserPanel.getParserTableModel();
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
