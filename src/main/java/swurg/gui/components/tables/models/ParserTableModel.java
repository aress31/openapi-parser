package swurg.gui.components.tables.models;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

public final class ParserTableModel extends AnnotatedTableModel {
    private final List<HttpRequestResponse> entries = new ArrayList<>();

    public ParserTableModel() {
        super("#", "Scheme", "Method", "Server", "Path", "Parameters (COOKIE, URL)", "Description");
    }

    public void addRows(List<HttpRequestResponse> rows) {
        if (rows.isEmpty()) return;
        int first = entries.size();
        entries.addAll(rows);
        fireTableRowsInserted(first, entries.size() - 1);
    }

    public void removeRows(int[] modelRows) {
        if (modelRows.length == 0) return;
        Arrays.sort(modelRows);
        for (int i = modelRows.length - 1; i >= 0; i--) entries.remove(modelRows[i]);
        // A selection can span non-contiguous model rows after sorting or filtering.
        fireTableDataChanged();
    }

    public void clear() {
        if (entries.isEmpty()) return;
        int last = entries.size() - 1;
        entries.clear();
        fireTableRowsDeleted(0, last);
    }

    public HttpRequest requestAt(int row) {
        return entries.get(row).request();
    }

    public List<HttpRequestResponse> entries() {
        return List.copyOf(entries);
    }

    @Override
    public HighlightColor highlightAt(int row) {
        return entries.get(row).annotations().highlightColor();
    }

    @Override
    public void setHighlight(int row, HighlightColor color) {
        entries.get(row).annotations().setHighlightColor(color);
    }

    @Override
    public int getRowCount() {
        return entries.size();
    }

    @Override
    public Object getValueAt(int row, int column) {
        HttpRequest request = requestAt(row);
        return switch (column) {
            case 0 -> row;
            case 1 -> request.httpService().secure() ? "HTTPS" : "HTTP";
            case 2 -> request.method();
            case 3 -> request.httpService().host();
            case 4 -> request.path();
            case 5 ->
                request.parameters().stream()
                        .filter(parameter -> parameter.type() == HttpParameterType.COOKIE
                                || parameter.type() == HttpParameterType.URL)
                        .map(ParsedHttpParameter::name)
                        .collect(Collectors.joining(", "));
            case 6 -> {
                Annotations annotations = entries.get(row).annotations();
                yield annotations.hasNotes() ? annotations.notes() : "N/A";
            }
            default -> throw new IllegalArgumentException("Invalid column index");
        };
    }
}
