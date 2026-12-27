package swurg.gui.tables;

import burp.api.montoya.core.HighlightColor;
import java.util.List;
import javax.swing.table.AbstractTableModel;
import lombok.AccessLevel;
import lombok.Getter;

abstract class AnnotatedTableModel extends AbstractTableModel {
    @Getter(AccessLevel.PACKAGE)
    private final List<String> columnDescriptions;

    AnnotatedTableModel(String... columns) {
        columnDescriptions = List.of(columns);
    }

    @Override
    public int getColumnCount() {
        return columnDescriptions.size();
    }

    @Override
    public String getColumnName(int column) {
        // Swing uses short headings. CSV exports keep the full descriptions.
        String description = columnDescriptions.get(column);
        int details = description.indexOf(" (");
        return details > 0 ? description.substring(0, details) : description;
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return column == 0 ? Integer.class : String.class;
    }

    abstract HighlightColor highlightAt(int row);

    abstract void setHighlight(int row, HighlightColor color);
}
