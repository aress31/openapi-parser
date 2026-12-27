package swurg.gui.tables;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import swurg.parameters.ParameterReplacements;

public final class ParametersTableModel extends AnnotatedTableModel {
    private final ParameterReplacements replacements;
    private final Map<Integer, HighlightColor> highlights = new HashMap<>();

    private List<HttpParameter> parameters = List.of();

    public ParametersTableModel(ParameterReplacements replacements) {
        super(
                "#",
                "Parameter",
                "Type (BODY, COOKIE, URL)",
                "Parsed Value (Example Value or Data type)",
                "Edited Value");
        this.replacements = replacements;
    }

    public void setRequests(List<HttpRequestResponse> requests) {
        replacements.clearEdits();
        highlights.clear();
        parameters = requests.stream()
                .flatMap(entry -> entry.request().parameters().stream())
                .map(ParameterReplacements::parameterKey)
                .distinct()
                .toList();
        fireTableDataChanged();
    }

    @Override
    public int getRowCount() {
        return parameters.size();
    }

    @Override
    public boolean isCellEditable(int row, int column) {
        return column == 4;
    }

    @Override
    public Object getValueAt(int row, int column) {
        HttpParameter parameter = parameters.get(row);
        return switch (column) {
            case 0 -> row;
            case 1 -> parameter.name();
            case 2 -> parameter.type().toString();
            case 3 -> parameter.value();
            case 4 -> replacements.editedValue(parameter);
            default -> throw new IllegalArgumentException("Invalid column index");
        };
    }

    @Override
    public void setValueAt(Object value, int row, int column) {
        if (!isCellEditable(row, column)) throw new IllegalArgumentException("Invalid column index");

        replacements.setEditedValue(parameters.get(row), Objects.toString(value, ""));
        fireTableCellUpdated(row, column);
    }

    @Override
    HighlightColor highlightAt(int row) {
        return highlights.getOrDefault(row, HighlightColor.NONE);
    }

    @Override
    void setHighlight(int row, HighlightColor color) {
        if (color == HighlightColor.NONE) highlights.remove(row);
        else highlights.put(row, color);
    }
}
