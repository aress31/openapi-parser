package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import swurg.ui.tables.AnnotatedTable
import swurg.ui.tables.item
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.JPopupMenu

internal class ParserContextMenu(
    api: MontoyaApi,
    private val table: AnnotatedTable<ParserTableModel>,
    clearLog: () -> Unit,
) : JPopupMenu() {
    private val parser = table.tableModel
    private val copyUrl =
        add("Copy URL").apply {
            putClientProperty("html.disable", true)
            addActionListener {
                Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
            }
        }

    init {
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

    override fun firePopupMenuWillBecomeVisible() {
        val url = table.selectedModelRow?.let { parser.requestAt(it).url() }
        copyUrl.text = url ?: "Copy URL"
        copyUrl.isEnabled = url != null
        super.firePopupMenuWillBecomeVisible()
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
