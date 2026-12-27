package swurg.gui.components.tables;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.event.MouseAdapter;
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
import lombok.Getter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import swurg.gui.components.FilterPanel;
import swurg.gui.components.tables.models.AnnotatedTableModel;
import swurg.gui.components.tables.models.ParserTableModel;
import swurg.gui.components.tables.renderers.CustomTableCellRenderer;

public class TablePanel extends JPanel {

    @Getter
    private final JTable table;

    private final AnnotatedTableModel model;
    private final SwingUtils swingUtils;

    public TablePanel(AnnotatedTableModel model, SwingUtils swingUtils) {
        super(new GridBagLayout());
        this.model = model;
        this.swingUtils = swingUtils;
        table = new JTable(model);
        table.setDefaultRenderer(Object.class, new CustomTableCellRenderer(swingUtils));
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(model);
        table.setRowSorter(sorter);

        JScrollPane scrollPane = new JScrollPane(table);
        JPanel filterPanel = new FilterPanel(sorter);

        GridBagConstraints gbc = new GridBagConstraints();

        gbc.anchor = GridBagConstraints.NORTHWEST;
        this.add(filterPanel, gbc);

        gbc.fill = GridBagConstraints.BOTH;
        gbc.gridy = 1;
        gbc.weightx = 1;
        gbc.weighty = 1;
        this.add(scrollPane, gbc);
    }

    public TablePanel(ParserTableModel model, SwingUtils swingUtils, HttpRequestEditor viewer) {
        this(model, swingUtils);
        table.getSelectionModel().addListSelectionListener(event -> {
            if (event.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            viewer.setRequest(row < 0 ? null : model.requestAt(table.convertRowIndexToModel(row)));
        });
    }

    public void setContextMenu(JPopupMenu contextMenu) {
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
        table.addMouseListener(new TableMouseListener(contextMenu));
    }

    private JMenu createHighlightMenu() {
        JMenu menu = new JMenu("Highlight");
        for (HighlightColor color : HighlightColor.values()) {
            JMenuItem item = new JMenuItem();
            item.setOpaque(true);
            if (color != HighlightColor.NONE) item.setBackground(swingUtils.colorForHighLight(color));
            item.addActionListener(e -> {
                for (int row : table.getSelectedRows()) {
                    model.annotationsAt(table.convertRowIndexToModel(row)).setHighlightColor(color);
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

    private class TableMouseListener extends MouseAdapter {

        private final JPopupMenu contextMenu;

        public TableMouseListener(JPopupMenu contextMenu) {
            this.contextMenu = contextMenu;
        }

        @Override
        public void mouseReleased(MouseEvent e) {
            handleContextMenuEvent(e);
        }

        @Override
        public void mousePressed(MouseEvent e) {
            handleContextMenuEvent(e);
        }

        private void handleContextMenuEvent(MouseEvent e) {
            if (e.isPopupTrigger() && e.getComponent() instanceof JTable) {
                int selectedRow = table.rowAtPoint(e.getPoint());
                if (selectedRow < 0) return;

                if (!table.isRowSelected(selectedRow)) table.setRowSelectionInterval(selectedRow, selectedRow);

                contextMenu.show(e.getComponent(), e.getX(), e.getY());
            }
        }
    }
}
