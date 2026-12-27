package swurg.gui.views;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import swurg.gui.components.StatusPanel;
import swurg.gui.components.tables.TablePanel;
import swurg.gui.components.tables.models.ParametersTableModel;
import swurg.utilities.HtmlResourceLoader;

public final class ParametersPanel extends JPanel implements HttpHandler {
    private static final List<ToolType> TOOLS = List.of(
            ToolType.EXTENSIONS,
            ToolType.INTRUDER,
            ToolType.PROXY,
            ToolType.REPEATER,
            ToolType.SCANNER,
            ToolType.SEQUENCER,
            ToolType.TARGET);

    private final ParametersTableModel parametersTableModel = new ParametersTableModel();
    private final Set<ToolType> toolsInScope = new CopyOnWriteArraySet<>(Set.of(ToolType.PROXY, ToolType.REPEATER));

    public ParametersPanel(MontoyaApi montoyaApi) {
        super(new BorderLayout());

        TablePanel table =
                new TablePanel(parametersTableModel, montoyaApi.userInterface().swingUtils());
        table.setContextMenu(new JPopupMenu());

        JScrollPane help = new JScrollPane(HtmlResourceLoader.createEditorPane("howTo.html"));
        help.setBorder(BorderFactory.createTitledBorder("How To"));
        help.setPreferredSize(new Dimension(300, 200));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help);
        split.setResizeWeight(0.75);
        split.setOneTouchExpandable(true);

        add(createScopePanel(), BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(new StatusPanel(), BorderLayout.SOUTH);
    }

    public void setRequests(List<HttpRequestResponse> requests) {
        parametersTableModel.setRequests(requests);
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        if (!toolsInScope.contains(request.toolSource().toolType()) || !request.hasParameters()) {
            return RequestToBeSentAction.continueWith(request);
        }

        List<HttpParameter> replacements = parametersTableModel.replacementsFor(request.parameters());
        return RequestToBeSentAction.continueWith(
                replacements.isEmpty() ? request : request.withUpdatedParameters(replacements));
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    private JPanel createScopePanel() {
        JPanel panel = new JPanel();
        panel.setBorder(BorderFactory.createTitledBorder("Match/Replace Scope"));
        for (ToolType tool : TOOLS) {
            JCheckBox checkBox = new JCheckBox(tool.toolName(), toolsInScope.contains(tool));
            checkBox.addItemListener(e -> {
                if (checkBox.isSelected()) toolsInScope.add(tool);
                else toolsInScope.remove(tool);
            });
            panel.add(checkBox);
        }
        return panel;
    }
}
