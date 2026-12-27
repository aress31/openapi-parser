package swurg.gui.components.tables.models;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

public final class ParametersTableModel extends AnnotatedTableModel {
    private final Map<Integer, HighlightColor> highlights = new HashMap<>();
    // Swing edits these values while Burp's HTTP handler reads them.
    private final Map<HttpParameter, HttpParameter> replacements = new ConcurrentHashMap<>();

    private List<HttpParameter> parameters = List.of();

    public ParametersTableModel() {
        super(
                "#",
                "Parameter",
                "Type (BODY, COOKIE, URL)",
                "Parsed Value (Example Value or Data type)",
                "Edited Value");
    }

    public List<HttpParameter> replacementsFor(List<ParsedHttpParameter> parsed) {
        if (replacements.isEmpty()) return List.of();
        return parsed.stream()
                .map(ParametersTableModel::parameterKey)
                .map(replacements::get)
                .filter(Objects::nonNull)
                .toList();
    }

    public void setRequests(List<HttpRequestResponse> requests) {
        replacements.clear();
        highlights.clear();
        parameters = requests.stream()
                .flatMap(entry -> entry.request().parameters().stream())
                .map(ParametersTableModel::parameterKey)
                .distinct()
                .toList();
        fireTableDataChanged();
    }

    @Override
    public HighlightColor highlightAt(int row) {
        return highlights.getOrDefault(row, HighlightColor.NONE);
    }

    @Override
    public void setHighlight(int row, HighlightColor color) {
        if (color == HighlightColor.NONE) highlights.remove(row);
        else highlights.put(row, color);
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
            case 4 -> {
                HttpParameter replacement = replacements.get(parameter);
                yield replacement == null ? null : replacement.value();
            }
            default -> throw new IllegalArgumentException("Invalid column index");
        };
    }

    @Override
    public void setValueAt(Object value, int row, int column) {
        if (!isCellEditable(row, column)) throw new IllegalArgumentException("Invalid column index");

        HttpParameter parameter = parameters.get(row);
        String edited = Objects.toString(value, "");
        if (edited.isBlank()) {
            replacements.remove(parameter);
        } else {
            replacements.put(parameter, HttpParameter.parameter(parameter.name(), edited, parameter.type()));
        }
        fireTableCellUpdated(row, column);
    }

    // Offsets in the original request are not part of a parameter's identity.
    private static HttpParameter parameterKey(ParsedHttpParameter parameter) {
        return HttpParameter.parameter(parameter.name(), parameter.value(), parameter.type());
    }
}
