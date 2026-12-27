package swurg.gui.views;

import static burp.MyBurpExtension.COPYRIGHT;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import io.swagger.v3.oas.models.OpenAPI;
import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Image;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.prefs.Preferences;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import lombok.Getter;
import swurg.gui.components.HistoryFileChooser;
import swurg.gui.components.StatusPanel;
import swurg.gui.components.menus.ParserContextMenu;
import swurg.gui.components.tables.TablePanel;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.workers.Worker;

public class ParserPanel extends JPanel {

    private static final String TOOLTIP_TEXT =
            "You need to parse an OpenAPI specification to see its metadata within this tooltip.";

    private final MontoyaApi montoyaApi;
    private final Logging logging;
    private final ExecutorService loader = Executors.newSingleThreadExecutor(
            Thread.ofPlatform().daemon().name("OpenAPI Parser loader").factory());

    @Getter
    private final ParserTableModel parserTableModel;

    private final StatusPanel statusPanel = new StatusPanel();

    private final JLabel metadataLabel = new JLabel();

    private final JTextField resourceTextField = new JTextField();

    private JButton loadButton;

    public ParserPanel(MontoyaApi montoyaApi) {
        this.montoyaApi = montoyaApi;
        this.logging = montoyaApi.logging();
        montoyaApi.extension().registerUnloadingHandler(loader::shutdownNow);

        this.parserTableModel = new ParserTableModel();

        initComponents();
        addDocumentListener();
        parserTableModel.addTableModelListener(event -> {
            if (parserTableModel.getRowCount() == 0) metadataLabel.setToolTipText(TOOLTIP_TEXT);
        });

        ToolTipManager.sharedInstance().setInitialDelay(0);
        ToolTipManager.sharedInstance().setDismissDelay(Integer.MAX_VALUE);
    }

    private void addDocumentListener() {
        this.resourceTextField.getDocument().addDocumentListener(new DocumentListener() {
            private void updateLoadButton() {
                loadButton.setEnabled(!resourceTextField.getText().isBlank());
            }

            @Override
            public void insertUpdate(DocumentEvent e) {
                updateLoadButton();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updateLoadButton();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updateLoadButton();
            }
        });
    }

    private void initComponents() {
        setLayout(new BorderLayout());

        this.add(createNorthPanel(), BorderLayout.NORTH);
        this.add(createSplitPane(), BorderLayout.CENTER);
        this.add(this.statusPanel, BorderLayout.SOUTH);
    }

    public JPanel createNorthPanel() {
        JPanel resourcePanel = new JPanel(new GridBagLayout());

        resourcePanel.setBorder(BorderFactory.createMatteBorder(
                0, 0, 1, 0, UIManager.getLookAndFeelDefaults().getColor("Separator.foreground")));

        this.loadButton = createButton("Load", e -> loadResources(List.of(resourceTextField.getText())));
        this.loadButton.setEnabled(false);

        Icon icon = resizeIcon(UIManager.getIcon("OptionPane.informationIcon"), 26);
        this.metadataLabel.setIcon(icon);
        this.metadataLabel.setToolTipText(this.TOOLTIP_TEXT);

        JPanel eastPanel = new JPanel();
        eastPanel.add(this.metadataLabel);
        eastPanel.add(createButton("Browse", new BrowseButtonListener()));
        eastPanel.add(this.loadButton);

        GridBagConstraints gbc = new GridBagConstraints();

        gbc.insets = new Insets(0, 5, 0, 5);
        resourcePanel.add(new JLabel("Parse from local file or URL:"), gbc);

        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.gridx = 1;
        gbc.weightx = 1;
        gbc.insets = new Insets(0, 0, 0, 0);
        resourcePanel.add(this.resourceTextField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        gbc.insets = new Insets(0, 0, 0, 5);
        resourcePanel.add(eastPanel, gbc);

        return resourcePanel;
    }

    private JSplitPane createSplitPane() {
        HttpRequestEditor requestViewer = this.montoyaApi
                .userInterface()
                .createHttpRequestEditor(burp.api.montoya.ui.editor.EditorOptions.READ_ONLY);

        TablePanel tablePanel =
                new TablePanel(this.parserTableModel, montoyaApi.userInterface().swingUtils(), requestViewer);
        ParserContextMenu contextMenu = new ParserContextMenu(this.montoyaApi, tablePanel.getTable());
        tablePanel.setContextMenu(contextMenu);

        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.addTab("Request", requestViewer.uiComponent());

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        splitPane.setTopComponent(tablePanel);
        splitPane.setBottomComponent(tabbedPane);
        splitPane.setResizeWeight(0.6);

        return splitPane;
    }

    private JButton createButton(String buttonText, ActionListener listener) {
        JButton button = new JButton(buttonText);
        button.setBackground(UIManager.getColor("Burp.burpOrange"));
        button.setFont(
                new Font(button.getFont().getName(), Font.BOLD, button.getFont().getSize()));
        button.setForeground(UIManager.getColor("Burp.primaryButtonForeground"));
        button.addActionListener(listener);

        return button;
    }

    private Icon resizeIcon(Icon originalIcon, int iconWidth) {
        BufferedImage bufferedImage = new BufferedImage(
                originalIcon.getIconWidth(), originalIcon.getIconHeight(), BufferedImage.TYPE_INT_ARGB);

        Graphics2D graphics2D = bufferedImage.createGraphics();
        originalIcon.paintIcon(null, graphics2D, 0, 0);
        graphics2D.dispose();

        Image scaledImage = bufferedImage.getScaledInstance(iconWidth, iconWidth, Image.SCALE_SMOOTH);

        return new ImageIcon(scaledImage);
    }

    class BrowseButtonListener implements ActionListener {
        @Override
        public void actionPerformed(ActionEvent e) {
            Preferences prefs = Preferences.userRoot().node(getClass().getName());
            HistoryFileChooser fileChooser =
                    new HistoryFileChooser(prefs.get("LAST_USED_FOLDER", new File(".").getAbsolutePath()));
            if (fileChooser.showOpenDialog(ParserPanel.this) == JFileChooser.APPROVE_OPTION) {
                File file = fileChooser.getSelectedFile();
                prefs.put("LAST_USED_FOLDER", file.getParent());
                fileChooser.addFileToHistory(file);
                resourceTextField.setText(file.getAbsolutePath());
            }
        }
    }

    public void loadResources(List<String> resources) {
        if (resources.isEmpty()) return;
        resourceTextField.setText(resources.getLast());
        // Read the selected documents in order without blocking Swing's event thread.
        loader.execute(() -> {
            Worker worker = new Worker();
            for (String resource : resources) {
                if (loader.isShutdown()) return;
                try {
                    OpenAPI document = worker.processOpenAPI(resource);
                    String metadata = worker.parseMetadata(document);
                    var entries = worker.parseOpenAPI(document);
                    SwingUtilities.invokeLater(() -> {
                        if (loader.isShutdown()) return;
                        parserTableModel.addRows(entries);
                        metadataLabel.setToolTipText(metadata);
                        statusPanel.updateStatus(COPYRIGHT, UIManager.getColor("TextField.foreground"));
                    });
                } catch (Exception exception) {
                    String message = "Unable to read the OpenAPI resource: " + resource;
                    logging.logToError(message, exception);
                    SwingUtilities.invokeLater(() -> statusPanel.updateStatus(
                            message + ". Check the extension's error log for details.",
                            UIManager.getColor("BurpPalette.red1")));
                }
            }
        });
    }
}
