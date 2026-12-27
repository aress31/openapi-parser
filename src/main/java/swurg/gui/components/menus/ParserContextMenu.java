package swurg.gui.components.menus;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.Collections;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import swurg.gui.components.tables.models.ParserTableModel;

public class ParserContextMenu extends JPopupMenu {

    private final MontoyaApi montoyaApi;
    private final ParserTableModel model;

    private final JTable table;

    public ParserContextMenu(MontoyaApi montoyaApi, JTable table) {
        this.montoyaApi = montoyaApi;
        this.model = (ParserTableModel) table.getModel();

        this.table = table;

        initComponents();
    }

    private void initComponents() {
        this.add(createCopyToClipboardMenuItem());
        addSeparator();

        this.add(createAddToScopeMenuItem());
        addSeparator();

        this.add(createSendToPassiveScanMenuItem());
        this.add(createSendToActiveScanMenuItem());
        addSeparator();

        this.add(createSendToIntruderMenuItem());
        this.add(createSendToRepeaterMenuItem());
        this.add(createSendToOrganizerMenuItem());
        this.add(createSendToComparerMenuItem());
        addSeparator();

        this.add(createClearItemsMenuItem());
        this.add(createClearAllMenuItem());
        addSeparator();

        this.add(createAddToSiteMapMenuItem());
    }

    private HttpRequest getHttpRequestAt(int index) {
        return model.requestAt(index);
    }

    private void processSelectedRows(Consumer<Integer> action) {
        for (int row : table.getSelectedRows()) action.accept(table.convertRowIndexToModel(row));
    }

    private JMenuItem createCopyToClipboardMenuItem() {
        JMenuItem copyToClipboard = new JMenuItem();

        table.getSelectionModel().addListSelectionListener(event -> {
            int row = table.getSelectedRow();
            if (!event.getValueIsAdjusting() && row >= 0) {
                copyToClipboard.setText(
                        getHttpRequestAt(table.convertRowIndexToModel(row)).url());
            }
        });
        copyToClipboard.addActionListener(e -> {
            int row = table.getSelectedRow();
            if (row < 0) return;
            HttpRequest httpRequest = getHttpRequestAt(table.convertRowIndexToModel(row));
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(httpRequest.url()), null);
        });

        return copyToClipboard;
    }

    private JMenuItem createAddToScopeMenuItem() {
        JMenuItem addToScope = new JMenuItem("Add to scope");

        addToScope.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi.scope().includeInScope(httpRequest.url());
        }));

        return addToScope;
    }

    private JMenuItem createSendToPassiveScanMenuItem() {
        JMenuItem sendToScanner = new JMenuItem("Do passive scan");

        sendToScanner.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi
                    .scanner()
                    .startAudit(AuditConfiguration.auditConfiguration(
                            BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS))
                    .addRequest(httpRequest);
        }));

        return sendToScanner;
    }

    private JMenuItem createSendToActiveScanMenuItem() {
        JMenuItem sendToScanner = new JMenuItem("Do active scan");

        sendToScanner.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi
                    .scanner()
                    .startAudit(
                            AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS))
                    .addRequest(httpRequest);
        }));

        return sendToScanner;
    }

    private JMenuItem createSendToIntruderMenuItem() {
        JMenuItem sendToIntruder = new JMenuItem("Send to Intruder");

        sendToIntruder.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi.intruder().sendToIntruder(httpRequest);
        }));

        return sendToIntruder;
    }

    private JMenuItem createSendToRepeaterMenuItem() {
        JMenuItem sendToRepeater = new JMenuItem("Send to Repeater");

        sendToRepeater.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            String title =
                    "%s -> %s %s".formatted(httpRequest.httpService().host(), httpRequest.method(), httpRequest.path());
            montoyaApi.repeater().sendToRepeater(httpRequest, title);
        }));

        return sendToRepeater;
    }

    private JMenuItem createSendToOrganizerMenuItem() {
        JMenuItem sendToOrganizer = new JMenuItem("Send to Organizer");

        sendToOrganizer.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi.organizer().sendToOrganizer(httpRequest);
        }));

        return sendToOrganizer;
    }

    private JMenuItem createSendToComparerMenuItem() {
        JMenuItem sendToComparer = new JMenuItem("Send to Comparer (request)");

        sendToComparer.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi.comparer().sendToComparer(httpRequest.toByteArray());
        }));

        return sendToComparer;
    }

    private JMenuItem createClearItemsMenuItem() {
        JMenuItem clear = new JMenuItem("Delete item");
        clear.addActionListener(e -> IntStream.of(table.getSelectedRows())
                .map(table::convertRowIndexToModel)
                .boxed()
                .sorted(Collections.reverseOrder())
                .forEach(model::removeRow));
        return clear;
    }

    private JMenuItem createClearAllMenuItem() {
        JMenuItem clearAll = new JMenuItem("Clear log");
        clearAll.addActionListener(e -> model.clear());
        return clearAll;
    }

    private JMenuItem createAddToSiteMapMenuItem() {
        JMenuItem addToSiteMap = new JMenuItem("Add to site map");

        addToSiteMap.addActionListener(e -> processSelectedRows(index -> {
            HttpRequest httpRequest = getHttpRequestAt(index);
            montoyaApi.siteMap().add(HttpRequestResponse.httpRequestResponse(httpRequest, HttpResponse.httpResponse()));
        }));

        return addToSiteMap;
    }
}
