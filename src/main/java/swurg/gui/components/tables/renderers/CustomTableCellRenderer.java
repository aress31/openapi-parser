package swurg.gui.components.tables.renderers;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.ui.swing.SwingUtils;
import java.awt.Color;
import java.awt.Component;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import lombok.RequiredArgsConstructor;
import swurg.gui.components.tables.models.AnnotatedTableModel;

@RequiredArgsConstructor
public class CustomTableCellRenderer extends DefaultTableCellRenderer {
    private final SwingUtils swingUtils;

    @Override
    public Component getTableCellRendererComponent(
            JTable table, Object value, boolean selected, boolean hasFocus, int row, int column) {
        AnnotatedTableModel model = (AnnotatedTableModel) table.getModel();
        Annotations annotations = model.annotationsAt(table.convertRowIndexToModel(row));
        Color color =
                annotations.hasHighlightColor() ? swingUtils.colorForHighLight(annotations.highlightColor()) : null;
        setBackground(color);
        setForeground(color == null ? null : Color.BLACK);
        return super.getTableCellRendererComponent(table, value, selected, hasFocus, row, column);
    }
}
