package swurg.gui.components.tables;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Point;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Locale;
import javax.swing.JFileChooser;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import swurg.gui.components.FilterPanel;
import swurg.gui.components.menus.ParserContextMenu;
import swurg.gui.components.tables.models.AnnotatedTableModel;
import swurg.gui.components.tables.models.ParametersTableModel;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.gui.components.tables.renderers.CustomTableCellRenderer;

public final class TablePanel extends JPanel {
    private final AnnotatedTableModel model;
    private final SwingUtils swingUtils;
    private final JTable table;

    private TablePanel(AnnotatedTableModel model, SwingUtils swingUtils) {
        super(new BorderLayout());
        this.model = model;
        this.swingUtils = swingUtils;
        table = new JTable(model) {
            @Override
            public Point getPopupLocation(MouseEvent event) {
                if (event != null) {
                    int row = rowAtPoint(event.getPoint());
                    if (row >= 0 && !isRowSelected(row)) setRowSelectionInterval(row, row);
                }
                return super.getPopupLocation(event);
            }
        };
        var columns = table.getColumnModel();
        columns.getColumn(0).setMaxWidth(table.getFontMetrics(table.getFont()).stringWidth("000000") + 10);
        // Keep the full column descriptions in the model for CSV exports.
        for (int i = 0; i < columns.getColumnCount(); i++) {
            String name = model.getColumnName(i);
            int details = name.indexOf(" (");
            if (details > 0) columns.getColumn(i).setHeaderValue(name.substring(0, details));
        }
        table.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, new CustomTableCellRenderer(swingUtils));
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(model);
        sorter.setSortsOnUpdates(true);
        table.setRowSorter(sorter);

        add(new FilterPanel(sorter), BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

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
            if (color != HighlightColor.NONE) {
                item.setBackground(swingUtils.colorForHighLight(color));
                item.setForeground(Color.BLACK);
            }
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
            for (int column = 0; column < model.getColumnCount(); column++) {
                csv.print(model.getColumnName(column));
            }
            csv.println();
            for (int row : table.getSelectedRows()) {
                int modelRow = table.convertRowIndexToModel(row);
                for (int column = 0; column < model.getColumnCount(); column++) {
                    csv.print(model.getValueAt(modelRow, column));
                }
                csv.println();
            }
        }
    }
}
