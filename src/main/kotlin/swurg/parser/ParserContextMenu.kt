package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import com.formdev.flatlaf.util.SystemInfo
import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.item
import swurg.ui.components.runAction
import swurg.ui.tables.AnnotatedTable
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.awt.event.InputEvent
import java.awt.event.KeyEvent
import javax.swing.JPopupMenu
import javax.swing.KeyStroke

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
        }

    init {
        addSeparator()
        requestItem("Add to scope", Feather.CROSSHAIR) { api.scope().includeInScope(it.url()) }
        requestItem("Add to site map", Feather.MAP) {
            api.siteMap().add(HttpRequestResponse.httpRequestResponse(it, HttpResponse.httpResponse()))
        }
        if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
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
        }
        addSeparator()
        requestItem("Send to Intruder", Feather.TARGET, KeyEvent.VK_I) { api.intruder().sendToIntruder(it) }
        requestItem("Send to Repeater", Feather.REPEAT, KeyEvent.VK_R) { request ->
            val title = "${request.httpService().host()} -> ${request.method()} ${request.path()}"
            api.repeater().sendToRepeater(request, title)
        }
        // Of these Send to actions, only Comparer currently accepts multiple requests in one Montoya call.
        item("Send to Comparer", Feather.COLUMNS) {
            table.runAction(logging, "$text failed", "Check Comparer before retrying.") {
                val requests = table.selectedModelRows.map { tableModel.entryAt(it).request.toByteArray() }
                if (requests.isNotEmpty()) api.comparer().sendToComparer(*requests.toTypedArray())
            }
        }
        requestItem("Send to Decoder", Feather.CODE) { api.decoder().sendToDecoder(it.toByteArray()) }
        requestItem("Send to Organizer", Feather.BOOKMARK, KeyEvent.VK_O) { api.organizer().sendToOrganizer(it) }
        addSeparator()
        item("Remove from list", Feather.MINUS_CIRCLE) { tableModel.removeRows(table.selectedModelRows) }
        item("Clear log", Feather.TRASH_2) { clearLog() }
    }

    override fun firePopupMenuWillBecomeVisible() {
        val url = table.selectedModelRow?.let { tableModel.entryAt(it).request.url() }
        copyUrl.text = url ?: "Copy URL"
        copyUrl.isEnabled = url != null
        super.firePopupMenuWillBecomeVisible()
    }

    private fun requestItem(
        label: String,
        glyph: Ikon,
        keyCode: Int? = null,
        action: (HttpRequest) -> Unit,
    ) {
        val menuItem =
            item(label, glyph) {
                table.runAction(logging, "$label failed", "Some requests may already have been processed. Check Burp before retrying.") {
                    for (row in table.selectedModelRows) action(tableModel.entryAt(row).request)
                }
            }
        // Montoya hotkey contexts exclude extension-owned tables.
        if (keyCode != null) {
            val modifier = if (SystemInfo.isMacOS) InputEvent.META_DOWN_MASK else InputEvent.CTRL_DOWN_MASK
            menuItem.accelerator = KeyStroke.getKeyStroke(keyCode, modifier)
            table.registerKeyboardAction({ menuItem.doClick(0) }, menuItem.accelerator, WHEN_FOCUSED)
        }
    }
}
