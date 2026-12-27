package swurg.gui.components.tables.renderers;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.Color;
import java.awt.Component;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import swurg.gui.components.tables.models.AnnotatedTableModel;

public final class CustomTableCellRenderer extends DefaultTableCellRenderer {
    private final SwingUtils swingUtils;

    public CustomTableCellRenderer(SwingUtils swingUtils) {
        this.swingUtils = swingUtils;
        // Render descriptions and parameter values as text, including any HTML in the document.
        putClientProperty("html.disable", Boolean.TRUE);
    }

    @Override
    public Component getTableCellRendererComponent(
            JTable table, Object value, boolean selected, boolean hasFocus, int row, int column) {
        AnnotatedTableModel model = (AnnotatedTableModel) table.getModel();
        HighlightColor highlight = model.highlightAt(table.convertRowIndexToModel(row));
        Color color =
                highlight == null || highlight == HighlightColor.NONE ? null : swingUtils.colorForHighLight(highlight);
        setBackground(color);
        setForeground(color == null ? null : Color.BLACK);
        return super.getTableCellRendererComponent(table, value, selected, hasFocus, row, column);
    }
}
