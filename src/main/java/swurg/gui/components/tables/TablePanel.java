package swurg.gui.components.tables;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Point;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Locale;
import java.util.stream.IntStream;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableRowSorter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import swurg.gui.components.FilterPanel;
import swurg.gui.components.menus.ParserContextMenu;
import swurg.gui.components.tables.models.AnnotatedTableModel;
import swurg.gui.components.tables.models.ParametersTableModel;
import swurg.gui.components.tables.models.ParserTableModel;

public final class TablePanel extends JPanel {
    private final AnnotatedTableModel model;
    private final SwingUtils swingUtils;
    private final JTable table;

    public static TablePanel forParser(
            ParserTableModel model, MontoyaApi montoyaApi, HttpRequestEditor viewer, Runnable clearLog) {
        TablePanel panel = new TablePanel(model, montoyaApi.userInterface().swingUtils());
        JTable table = panel.table;
        table.getSelectionModel().addListSelectionListener(event -> {
            if (event.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            viewer.setRequest(row < 0 ? null : model.requestAt(table.convertRowIndexToModel(row)));
        });
        panel.installContextMenu(new ParserContextMenu(montoyaApi, table, clearLog));
        return panel;
    }

    public static TablePanel forParameters(ParametersTableModel model, SwingUtils swingUtils) {
        TablePanel panel = new TablePanel(model, swingUtils);
        panel.installContextMenu(new JPopupMenu());
        return panel;
    }

    private TablePanel(AnnotatedTableModel model, SwingUtils swingUtils) {
        super(new BorderLayout());
        this.model = model;
        this.swingUtils = swingUtils;
        table = createTable();
        table.getColumn("#").setMaxWidth(table.getFontMetrics(table.getFont()).stringWidth("000000") + 10);
        table.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);

        // Treat descriptions and parameter values as plain text, even when they contain HTML.
        var textRenderer = new DefaultTableCellRenderer();
        textRenderer.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(String.class, textRenderer);

        var sorter = new TableRowSorter<>(model);
        sorter.setSortsOnUpdates(true);
        table.setRowSorter(sorter);

        add(new FilterPanel(sorter), BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    private JTable createTable() {
        return new JTable(model) {
            @Override
            public Component prepareRenderer(TableCellRenderer renderer, int row, int column) {
                // Set the unselected colours before Swing applies selection and focus.
                if (renderer instanceof DefaultTableCellRenderer cell) {
                    applyHighlight(cell, model.highlightAt(convertRowIndexToModel(row)));
                }
                return super.prepareRenderer(renderer, row, column);
            }

            @Override
            public Point getPopupLocation(MouseEvent event) {
                if (event != null) {
                    int row = rowAtPoint(event.getPoint());
                    if (row >= 0 && !isRowSelected(row)) setRowSelectionInterval(row, row);
                }
                return super.getPopupLocation(event);
            }
        };
    }

    private void installContextMenu(JPopupMenu contextMenu) {
        JMenuItem exportCsvMenuItem = new JMenuItem("Export to CSV");
        exportCsvMenuItem.addActionListener(e -> {
            try {
                exportTableToCsv();
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, ex.getMessage(), "CSV export failed", JOptionPane.ERROR_MESSAGE);
            }
        });
        if (contextMenu.getComponentCount() > 0) contextMenu.addSeparator();
        contextMenu.add(createHighlightMenu());
        contextMenu.add(exportCsvMenuItem);
        table.setComponentPopupMenu(contextMenu);
    }

    private JMenu createHighlightMenu() {
        JMenu menu = new JMenu("Highlight");
        for (HighlightColor color : HighlightColor.values()) {
            JMenuItem item = new JMenuItem(color.displayName());
            item.setOpaque(true);
            if (color != HighlightColor.NONE) applyHighlight(item, color);
            item.addActionListener(e -> {
                for (int row : table.getSelectedRows()) {
                    model.setHighlight(table.convertRowIndexToModel(row), color);
                }
                table.repaint();
            });
            menu.add(item);
        }
        return menu;
    }

    private void applyHighlight(JComponent component, HighlightColor highlight) {
        Color color =
                highlight == null || highlight == HighlightColor.NONE ? null : swingUtils.colorForHighLight(highlight);
        component.setBackground(color);
        component.setForeground(color == null ? null : Color.BLACK);
    }

    private void exportTableToCsv() throws IOException {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Specify a file to save the CSV data");
        if (fileChooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;

        File file = fileChooser.getSelectedFile();
        if (!file.getName().toLowerCase(Locale.ROOT).endsWith(".csv")) {
            file = new File(file.getParentFile(), file.getName() + ".csv");
        }

        try (var writer = Files.newBufferedWriter(file.toPath());
                CSVPrinter csv = CSVFormat.DEFAULT.print(writer)) {
            csv.printRecord(model.getColumnDescriptions());
            for (int row : table.getSelectedRows()) {
                int modelRow = table.convertRowIndexToModel(row);
                csv.printRecord(IntStream.range(0, model.getColumnCount())
                        .mapToObj(column -> model.getValueAt(modelRow, column)));
            }
        }
    }
}
