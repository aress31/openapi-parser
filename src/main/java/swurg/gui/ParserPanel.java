package swurg.gui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.List;
import java.util.concurrent.ExecutorService;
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
import org.kordamp.ikonli.feather.Feather;
import swurg.gui.components.HistoryFileChooser;
import swurg.gui.components.TextChangeListener;
import swurg.gui.tables.ParserTableModel;
import swurg.gui.tables.TablePanel;
import swurg.parser.OpenApiDocumentLoader;

final class ParserPanel extends JPanel {
    private final MontoyaApi montoyaApi;
    private final ParserTableModel parserTableModel;
    private final ExecutorService loader;

    private final JLabel errorLabel = new JLabel("", JLabel.CENTER);
    private final JLabel metadataLabel = new JLabel(UIManager.getIcon("OptionPane.informationIcon"));
    private final JTextField resourceTextField = new JTextField();

    // Clear log invalidates both queued loads and results waiting for Swing.
    private volatile long generation;

    ParserPanel(MontoyaApi montoyaApi, ParserTableModel parserTableModel, ExecutorService loader) {
        super(new BorderLayout());
        this.montoyaApi = montoyaApi;
        this.parserTableModel = parserTableModel;
        this.loader = loader;
        add(createResourcePanel(), BorderLayout.NORTH);
        CardLayout cards = new CardLayout();
        JPanel content = new JPanel(cards);
        content.add(createEmptyState(), "empty");
        content.add(createSplitPane(), "requests");
        add(content, BorderLayout.CENTER);
        errorLabel.putClientProperty("html.disable", Boolean.TRUE);
        errorLabel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        errorLabel.setVisible(false);
        add(errorLabel, BorderLayout.SOUTH);
        parserTableModel.addTableModelListener(event -> {
            boolean empty = parserTableModel.getRowCount() == 0;
            cards.show(content, empty ? "empty" : "requests");
            if (empty) metadataLabel.setVisible(false);
        });
    }

    void loadResources(List<String> resources) {
        if (resources.isEmpty() || loader.isShutdown()) return;
        resourceTextField.setText(resources.getLast());
        load(resources, false);
    }

    private void load(List<String> resources, boolean loadExample) {
        if (loader.isShutdown()) return;
        long batch = generation;
        loader.execute(() -> {
            for (String resource : resources) {
                if (batch != generation || loader.isShutdown()) return;
                try {
                    var document =
                            loadExample ? OpenApiDocumentLoader.loadExample() : OpenApiDocumentLoader.load(resource);
                    publish(batch, () -> {
                        if (loadExample && parserTableModel.getRowCount() > 0) return;
                        parserTableModel.addDocument(document.entries(), loadExample);
                        metadataLabel.setToolTipText(document.metadata());
                        metadataLabel.setVisible(!document.metadata().isBlank());
                        setError(null);
                    });
                } catch (Exception exception) {
                    String message = "Unable to read the OpenAPI resource: " + resource;
                    publish(batch, () -> {
                        montoyaApi.logging().logToError(message, exception);
                        setError(message + ". Check the extension's error log for details.");
                    });
                }
            }
        });
    }

    private void publish(long batch, Runnable update) {
        SwingUtilities.invokeLater(() -> {
            if (batch == generation && !loader.isShutdown()) update.run();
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
        metadataLabel.setVisible(false);
        actions.add(metadataLabel);
        actions.add(browse);
        actions.add(load);
        panel.add(actions);
        return panel;
    }

    private JPanel createEmptyState() {
        JButton loadExample = new JButton("Try a sample");
        loadExample.setIcon(Icons.themed(Feather.FILE_TEXT, loadExample));
        loadExample.setToolTipText("Open a bundled example with isolated parameter edits");
        loadExample.addActionListener(event -> load(List.of("the bundled example"), true));
        return new EmptyState(
                "/images/empty-parser.svg",
                "Load an API document",
                "Choose a JSON or YAML file or paste a URL above to\npreview the HTTP requests.",
                loadExample,
                "Swagger 2.0   ·   OpenAPI 3.0.x   ·   OpenAPI 3.1.x");
    }

    private JSplitPane createSplitPane() {
        var ui = montoyaApi.userInterface();
        HttpRequestEditor viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY);
        TablePanel table = TablePanel.forParser(parserTableModel, montoyaApi, viewer, this::clearLog);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Request", viewer.uiComponent());
        // Give the resize weight control over the initial split, too.
        table.setPreferredSize(table.getMinimumSize());
        tabs.setPreferredSize(tabs.getMinimumSize());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs);
        split.setResizeWeight(0.6);
        return split;
    }

    private void setError(String message) {
        errorLabel.setForeground(UIManager.getColor("BurpPalette.red1"));
        errorLabel.setText(message);
        errorLabel.setVisible(message != null);
    }

    private void clearLog() {
        generation++;
        parserTableModel.clear();
        setError(null);
    }
}
