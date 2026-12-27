package swurg.gui.components.tables.models;

import burp.api.montoya.core.HighlightColor;
import javax.swing.table.AbstractTableModel;

public abstract class AnnotatedTableModel extends AbstractTableModel {
    private final String[] columns;

    protected AnnotatedTableModel(String... columns) {
        this.columns = columns;
    }

    public abstract HighlightColor highlightAt(int row);

    public abstract void setHighlight(int row, HighlightColor color);

    @Override
    public int getColumnCount() {
        return columns.length;
    }

    @Override
    public String getColumnName(int column) {
        return columns[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return column == 0 ? Integer.class : String.class;
    }
}
