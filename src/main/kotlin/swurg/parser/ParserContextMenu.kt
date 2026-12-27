package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import swurg.ui.tables.item
import swurg.ui.tables.selectedModelRow
import swurg.ui.tables.selectedModelRows
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.JPopupMenu
import javax.swing.JTable

internal class ParserContextMenu(
    api: MontoyaApi,
    private val table: JTable,
    private val parser: ParserTableModel,
    clearLog: () -> Unit,
) : JPopupMenu() {
    private val selectedUrl: String?
        get() = table.selectedModelRow?.let { parser.requestAt(it).url() }

    init {
        val copy =
            item("") {
                selectedUrl?.let { Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(it), null) }
            }
        copy.putClientProperty("html.disable", true)
        table.selectionModel.addListSelectionListener {
            if (!it.valueIsAdjusting) copy.text = selectedUrl.orEmpty()
        }
        addSeparator()
        requestItem("Add to scope") { api.scope().includeInScope(it.url()) }
        addSeparator()
        requestItem("Do passive scan") {
            api
                .scanner()
                .startAudit(
                    AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS),
                ).addRequest(it)
        }
        requestItem("Do active scan") {
            api
                .scanner()
                .startAudit(
                    AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS),
                ).addRequest(it)
        }
        addSeparator()
        requestItem("Send to Intruder") { api.intruder().sendToIntruder(it) }
        requestItem("Send to Repeater") {
            val title = "${it.httpService().host()} -> ${it.method()} ${it.path()}"
            api.repeater().sendToRepeater(it, title)
        }
        requestItem("Send to Organizer") { api.organizer().sendToOrganizer(it) }
        requestItem("Send to Comparer (request)") { api.comparer().sendToComparer(it.toByteArray()) }
        addSeparator()
        item("Delete item") { parser.removeRows(table.selectedModelRows) }
        item("Clear log", clearLog)
        addSeparator()
        requestItem("Add to site map") { api.siteMap().add(HttpRequestResponse.httpRequestResponse(it, HttpResponse.httpResponse())) }
    }

    private fun requestItem(
        label: String,
        action: (HttpRequest) -> Unit,
    ) {
        item(label) {
            for (row in table.selectedModelRows) action(parser.requestAt(row))
        }
    }
}
