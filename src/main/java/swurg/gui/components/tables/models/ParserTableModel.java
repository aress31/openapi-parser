package swurg.gui.components.tables.models;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

public class ParserTableModel extends AnnotatedTableModel {
    public ParserTableModel() {
        super("#", "Scheme", "Method", "Server", "Path", "Parameters (COOKIE, URL)", "Description");
    }

    private final List<HttpRequestResponse> entries = new ArrayList<>();

    public void addRows(List<HttpRequestResponse> rows) {
        if (rows.isEmpty()) return;
        int first = entries.size();
        entries.addAll(rows);
        fireTableRowsInserted(first, entries.size() - 1);
    }

    public void removeRow(int index) {
        entries.remove(index);
        fireTableRowsDeleted(index, index);
    }

    public void clear() {
        if (entries.isEmpty()) return;
        int last = entries.size() - 1;
        entries.clear();
        fireTableRowsDeleted(0, last);
    }

    @Override
    public Annotations annotationsAt(int row) {
        return entries.get(row).annotations();
    }

    public HttpRequest requestAt(int row) {
        return entries.get(row).request();
    }

    public List<HttpRequestResponse> entries() {
        return List.copyOf(entries);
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
                Annotations annotations = annotationsAt(row);
                yield annotations.hasNotes() ? annotations.notes() : "N/A";
            }
            default -> throw new IllegalArgumentException("Invalid column index");
        };
    }
}
