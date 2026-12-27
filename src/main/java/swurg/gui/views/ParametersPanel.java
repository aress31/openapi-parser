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
import java.awt.Frame;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.ItemEvent;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import swurg.gui.components.StatusPanel;
import swurg.gui.components.tables.TablePanel;
import swurg.gui.components.tables.models.ParametersTableModel;
import swurg.utilities.HtmlResourceLoader;

public class ParametersPanel extends JPanel implements HttpHandler {

    private final MontoyaApi montoyaApi;
    private final Frame suiteFrame;

    private final ParametersTableModel parametersTableModel;

    private final Set<ToolType> toolsInScope = new CopyOnWriteArraySet<>();
    private static final List<ToolType> TOOLS = List.of(
            ToolType.EXTENSIONS,
            ToolType.INTRUDER,
            ToolType.PROXY,
            ToolType.REPEATER,
            ToolType.SCANNER,
            ToolType.SEQUENCER,
            ToolType.TARGET);

    private JScrollPane scrollPane;

    public ParametersPanel(MontoyaApi montoyaApi) {
        this.montoyaApi = montoyaApi;
        this.suiteFrame = montoyaApi.userInterface().swingUtils().suiteFrame();

        this.parametersTableModel = new ParametersTableModel();

        initComponents();
        addComponentListeners();
    }

    private void addComponentListeners() {
        this.addComponentListener(new ComponentAdapter() {
            private void setScrollPanePreferredSize() {
                int newWidth = (int) (suiteFrame.getWidth() * 0.25);
                int newHeight = suiteFrame.getHeight() - 210;

                scrollPane.setPreferredSize(new Dimension(newWidth, newHeight));
            }

            @Override
            public void componentResized(ComponentEvent e) {
                setScrollPanePreferredSize();
            }

            @Override
            public void componentShown(ComponentEvent e) {
                setScrollPanePreferredSize();
            }
        });
    }

    private void initComponents() {
        this.setLayout(new BorderLayout());

        TablePanel tablePanel =
                new TablePanel(parametersTableModel, montoyaApi.userInterface().swingUtils());
        tablePanel.setContextMenu(new JPopupMenu());

        this.add(createNorthPanel(), BorderLayout.NORTH);
        this.add(tablePanel, BorderLayout.CENTER);
        this.add(createEastPanel(), BorderLayout.EAST);
        this.add(new StatusPanel(), BorderLayout.SOUTH);
    }

    private JPanel createNorthPanel() {
        JPanel northPanel = new JPanel();
        northPanel.setBorder(BorderFactory.createTitledBorder("Match/Replace Scope"));

        TOOLS.forEach(tool -> {
            JCheckBox checkBox = new JCheckBox(tool.name());
            checkBox.setSelected(tool.equals(ToolType.PROXY) || tool.equals(ToolType.REPEATER));

            if (checkBox.isSelected()) toolsInScope.add(tool);

            checkBox.addItemListener(e -> {
                if (e.getStateChange() == ItemEvent.SELECTED) toolsInScope.add(tool);
                else toolsInScope.remove(tool);
            });

            northPanel.add(checkBox);
        });

        return northPanel;
    }

    private JPanel createEastPanel() {
        JPanel panel = new JPanel();
        panel.setBorder(BorderFactory.createTitledBorder("How To"));

        this.scrollPane = new JScrollPane(HtmlResourceLoader.createEditorPane("howTo.html"));
        this.scrollPane.setBorder(null);

        panel.add(this.scrollPane);

        return panel;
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
}
