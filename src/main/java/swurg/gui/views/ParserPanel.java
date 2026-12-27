package swurg.gui.views;

import static burp.MyBurpExtension.COPYRIGHT;
import static burp.MyBurpExtension.EXTENSION;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import io.swagger.v3.oas.models.OpenAPI;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import lombok.Getter;
import swurg.gui.components.HistoryFileChooser;
import swurg.gui.components.StatusPanel;
import swurg.gui.components.TextChangeListener;
import swurg.gui.components.menus.ParserContextMenu;
import swurg.gui.components.tables.TablePanel;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.workers.Worker;

public final class ParserPanel extends JPanel {
    private static final String TOOLTIP_TEXT = "Load an OpenAPI document to see its metadata.";

    private final MontoyaApi montoyaApi;
    private final ExecutorService loader = Executors.newSingleThreadExecutor(
            Thread.ofPlatform().daemon().name(EXTENSION + " loader").factory());

    @Getter
    private final ParserTableModel parserTableModel = new ParserTableModel();

    private final StatusPanel statusPanel = new StatusPanel();
    private final JLabel metadataLabel = new JLabel(UIManager.getIcon("OptionPane.informationIcon"));
    private final JTextField resourceTextField = new JTextField();

    // Clear log invalidates both queued loads and results waiting for Swing.
    private volatile long generation;

    public ParserPanel(MontoyaApi montoyaApi) {
        super(new BorderLayout());
        this.montoyaApi = montoyaApi;
        montoyaApi.extension().registerUnloadingHandler(loader::shutdownNow);
        add(createResourcePanel(), BorderLayout.NORTH);
        add(createSplitPane(), BorderLayout.CENTER);
        add(statusPanel, BorderLayout.SOUTH);
        parserTableModel.addTableModelListener(event -> {
            if (parserTableModel.getRowCount() == 0) metadataLabel.setToolTipText(TOOLTIP_TEXT);
        });
    }

    public void loadResources(List<String> resources) {
        if (resources.isEmpty() || loader.isShutdown()) return;
        resourceTextField.setText(resources.getLast());
        long batch = generation;
        loader.execute(() -> {
            Worker worker = new Worker();
            for (String resource : resources) {
                if (batch != generation || loader.isShutdown()) return;
                try {
                    OpenAPI document = worker.processOpenAPI(resource);
                    String metadata = worker.parseMetadata(document);
                    var entries = worker.parseOpenAPI(document);
                    publish(batch, () -> {
                        parserTableModel.addRows(entries);
                        metadataLabel.setToolTipText(metadata);
                        statusPanel.updateStatus(COPYRIGHT, UIManager.getColor("TextField.foreground"));
                    });
                } catch (Exception exception) {
                    String message = "Unable to read the OpenAPI resource: " + resource;
                    publish(batch, () -> {
                        montoyaApi.logging().logToError(message, exception);
                        statusPanel.updateStatus(
                                message + ". Check the extension's error log for details.",
                                UIManager.getColor("BurpPalette.red1"));
                    });
                }
            }
        });
    }

    private JPanel createResourcePanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(4, 5, 4, 5));
        JLabel label = new JLabel("Parse from local file or URL:");
        label.setLabelFor(resourceTextField);
        panel.add(label);
        GridBagConstraints field = new GridBagConstraints();
        field.weightx = 1;
        field.insets = new Insets(0, 5, 0, 0);
        field.fill = GridBagConstraints.HORIZONTAL;
        panel.add(resourceTextField, field);

        JButton load = new JButton("Load");
        load.addActionListener(event -> loadResources(List.of(resourceTextField.getText())));
        load.setEnabled(false);
        resourceTextField.addActionListener(event -> load.doClick(0));
        resourceTextField
                .getDocument()
                .addDocumentListener(new TextChangeListener(
                        () -> load.setEnabled(!resourceTextField.getText().isBlank())));

        JButton browse = new JButton("Browse");
        browse.addActionListener(event -> {
            HistoryFileChooser chooser =
                    new HistoryFileChooser(montoyaApi.persistence().preferences());
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                resourceTextField.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        });

        JPanel actions = new JPanel();
        metadataLabel.setToolTipText(TOOLTIP_TEXT);
        actions.add(metadataLabel);
        actions.add(browse);
        actions.add(load);
        panel.add(actions);
        return panel;
    }

    private JSplitPane createSplitPane() {
        var ui = montoyaApi.userInterface();
        HttpRequestEditor viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY);
        TablePanel table = new TablePanel(parserTableModel, ui.swingUtils(), viewer);
        table.setContextMenu(new ParserContextMenu(montoyaApi, table.getTable(), this::clearLog));

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Request", viewer.uiComponent());
        // Give the resize weight control over the initial split, too.
        table.setPreferredSize(table.getMinimumSize());
        tabs.setPreferredSize(tabs.getMinimumSize());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs);
        split.setResizeWeight(0.6);
        return split;
    }

    private void clearLog() {
        generation++;
        parserTableModel.clear();
        metadataLabel.setToolTipText(TOOLTIP_TEXT);
        statusPanel.updateStatus(COPYRIGHT, UIManager.getColor("TextField.foreground"));
    }

    private void publish(long batch, Runnable update) {
        SwingUtilities.invokeLater(() -> {
            if (batch == generation && !loader.isShutdown()) update.run();
        });
    }
}
