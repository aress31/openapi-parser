package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.runAction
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
    private val tableModel = table.tableModel
    private val logging = api.logging()
    private val copyUrl =
        item("Copy URL", Feather.COPY) {
            table.runAction(logging, "Could not copy the URL", "Check that your clipboard is available and try again.") {
                Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
            }
        }.apply { putClientProperty("html.disable", true) }

    init {
        addSeparator()
        requestItem("Add to scope", Feather.CROSSHAIR) { api.scope().includeInScope(it.url()) }
        requestItem("Add to site map", Feather.MAP) {
            api.siteMap().add(HttpRequestResponse.httpRequestResponse(it, HttpResponse.httpResponse()))
        }
        addSeparator()
        requestItem("Do passive scan", Feather.EYE) {
            api
                .scanner()
                .startAudit(
                    AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS),
                ).addRequest(it)
        }
        requestItem("Do active scan", Feather.ACTIVITY) {
            api
                .scanner()
                .startAudit(
                    AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS),
                ).addRequest(it)
        }
        addSeparator()
        requestItem("Send to Intruder", Feather.TARGET) { api.intruder().sendToIntruder(it) }
        requestItem("Send to Repeater", Feather.REPEAT) { request ->
            val title = "${request.httpService().host()} -> ${request.method()} ${request.path()}"
            api.repeater().sendToRepeater(request, title)
        }
        requestItem("Send to Organizer", Feather.BOOKMARK) { api.organizer().sendToOrganizer(it) }
        requestItem("Send to Comparer (request)", Feather.COLUMNS) { api.comparer().sendToComparer(it.toByteArray()) }
        addSeparator()
        item("Delete item", Feather.MINUS_CIRCLE) { tableModel.removeRows(table.selectedModelRows) }
        item("Clear log", Feather.TRASH_2) { clearLog() }
    }

    override fun firePopupMenuWillBecomeVisible() {
        val url = table.selectedModelRow?.let { tableModel.requestAt(it).url() }
        copyUrl.text = url ?: "Copy URL"
        copyUrl.isEnabled = url != null
        super.firePopupMenuWillBecomeVisible()
    }

    private fun requestItem(
        label: String,
        glyph: Ikon,
        action: (HttpRequest) -> Unit,
    ) {
        item(label, glyph) {
            table.runAction(logging, "$label failed", "Some requests may already have been processed. Check Burp before retrying.") {
                for (row in table.selectedModelRows) action(tableModel.requestAt(row))
            }
        }
    }
}
