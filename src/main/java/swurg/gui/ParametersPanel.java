package swurg.gui;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Dimension;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import swurg.gui.tables.ParametersTableModel;
import swurg.gui.tables.ParserTableModel.Source;
import swurg.gui.tables.TablePanel;
import swurg.parameters.ParameterReplacements;

final class ParametersPanel extends JPanel {
    private static final String NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters.";
    private static final String NO_PARAMETERS = "No supported parameters were found in this document.";

    private static final List<ToolType> TOOLS = List.of(
            ToolType.EXTENSIONS,
            ToolType.INTRUDER,
            ToolType.PROXY,
            ToolType.REPEATER,
            ToolType.SCANNER,
            ToolType.SEQUENCER,
            ToolType.TARGET);

    private final SwingUtils swingUtils;
    private final ParameterReplacements liveReplacements;
    private final CardLayout cards = new CardLayout();
    private final JPanel content = new JPanel(cards);
    private final EmptyState emptyState = new EmptyState("/images/empty-parameters.svg", "No parameters", NO_DOCUMENT);
    private final JPanel editor = new JPanel(new BorderLayout());

    private ParametersTableModel model;

    ParametersPanel(SwingUtils swingUtils, ParameterReplacements replacements) {
        super(new BorderLayout());
        this.swingUtils = swingUtils;
        liveReplacements = replacements;
        content.add(emptyState, "empty");
        content.add(editor, "editor");
        add(content, BorderLayout.CENTER);
    }

    void setRequests(List<HttpRequestResponse> requests, Source source) {
        if (requests.isEmpty()) {
            if (model != null) {
                model.setRequests(List.of());
                model = null;
                editor.removeAll();
            }
        } else {
            if (model == null) {
                // Keep example edits and tool selections out of Burp's live HTTP handler.
                createEditor(source == Source.EXAMPLE ? new ParameterReplacements() : liveReplacements);
            }
            model.setRequests(requests);
        }
        emptyState.setMessage(source == Source.NONE ? NO_DOCUMENT : NO_PARAMETERS);
        cards.show(content, model == null || model.getRowCount() == 0 ? "empty" : "editor");
    }

    private void createEditor(ParameterReplacements replacements) {
        model = new ParametersTableModel(replacements);
        TablePanel table = TablePanel.forParameters(model, swingUtils);

        JScrollPane help = new JScrollPane(HtmlResourceLoader.createEditorPane("howTo.html"));
        help.setBorder(BorderFactory.createTitledBorder("How To"));
        help.setPreferredSize(new Dimension(300, 200));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help);
        split.setResizeWeight(0.75);
        split.setOneTouchExpandable(true);

        editor.add(createScopePanel(replacements), BorderLayout.NORTH);
        editor.add(split, BorderLayout.CENTER);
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
