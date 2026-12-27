package swurg.gui.components.tables.models;

import burp.api.montoya.core.HighlightColor;
import java.util.List;
import javax.swing.table.AbstractTableModel;
import lombok.Getter;

public abstract class AnnotatedTableModel extends AbstractTableModel {
    @Getter
    private final List<String> columnDescriptions;

    AnnotatedTableModel(String... columns) {
        columnDescriptions = List.of(columns);
    }

    public abstract HighlightColor highlightAt(int row);

    public abstract void setHighlight(int row, HighlightColor color);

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
}
