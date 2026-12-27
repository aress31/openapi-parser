package swurg.gui;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import swurg.gui.components.StatusPanel;
import swurg.gui.tables.ParametersTableModel;
import swurg.gui.tables.TablePanel;
import swurg.parameters.ParameterReplacements;

final class ParametersPanel extends JPanel {
    private static final List<ToolType> TOOLS = List.of(
            ToolType.EXTENSIONS,
            ToolType.INTRUDER,
            ToolType.PROXY,
            ToolType.REPEATER,
            ToolType.SCANNER,
            ToolType.SEQUENCER,
            ToolType.TARGET);

    private final ParametersTableModel model;

    ParametersPanel(SwingUtils swingUtils, ParameterReplacements replacements) {
        super(new BorderLayout());
        model = new ParametersTableModel(replacements);
        TablePanel table = TablePanel.forParameters(model, swingUtils);

        JScrollPane help = new JScrollPane(HtmlResourceLoader.createEditorPane("howTo.html"));
        help.setBorder(BorderFactory.createTitledBorder("How To"));
        help.setPreferredSize(new Dimension(300, 200));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help);
        split.setResizeWeight(0.75);
        split.setOneTouchExpandable(true);

        add(createScopePanel(replacements), BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(new StatusPanel(), BorderLayout.SOUTH);
    }

    void setRequests(List<HttpRequestResponse> requests) {
        model.setRequests(requests);
    }

    private static JPanel createScopePanel(ParameterReplacements replacements) {
        JPanel panel = new JPanel();
        panel.setBorder(BorderFactory.createTitledBorder("Match/Replace Scope"));
        for (ToolType tool : TOOLS) {
            JCheckBox checkBox = new JCheckBox(tool.toolName(), replacements.isInScope(tool));
            checkBox.addItemListener(e -> replacements.setInScope(tool, checkBox.isSelected()));
            panel.add(checkBox);
        }
        return panel;
    }
}
