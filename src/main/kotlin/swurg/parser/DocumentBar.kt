package swurg.parser

import burp.api.montoya.persistence.Preferences
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.toolbarButton
import swurg.ui.tables.TableToolbar
import java.awt.CardLayout
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel

internal class DocumentBar(
    preferences: Preferences,
    private val model: ParserTableModel,
    onClear: () -> Unit,
    onDismiss: () -> Unit,
    onLoad: (String) -> Unit,
) : JPanel(CardLayout()) {
    private val cards get() = layout as CardLayout
    private val input =
        DocumentInput(
            preferences,
            onOpen = { resource ->
                if (model.rowCount > 0) cards.show(this, "summary")
                onLoad(resource)
            },
            onCancel = {
                onDismiss()
                cards.show(this, "summary")
            },
        )
    private val summary = TableToolbar("API document", Feather.FILE_TEXT)
    private val version = JLabel().styled(Styles.VERSION).apply { putClientProperty("html.disable", true) }
    private val server = JLabel().styled(Styles.MUTED).apply { putClientProperty("html.disable", true) }

    var resource: String by input::resource

    init {
        val addDocument =
            toolbarButton(Feather.PLUS, "Add another API document", "Add document…") {
                showInput()
                input.startAdding()
            }
        val clear =
            toolbarButton(Feather.TRASH_2, "Clear all requests and parameter edits", "Clear log") {
                if (confirmClear()) onClear()
            }

        summary.apply {
            add(version, "wmax 140")
            add(server, "gapleft 10, wmin 0")
            addActions(addDocument, clear)
        }
        add(input, "input")
        add(summary, "summary")
        model.onRowsChanged(::refresh)
        refresh()
    }

    fun showInput() = cards.show(this, "input")

    private fun refresh() {
        input.canCancel = model.rowCount > 0
        if (!input.canCancel) return showInput()

        val documents = model.documents
        val document = documents.singleOrNull()
        val servers = model.servers
        summary.heading.text = document?.title ?: "${documents.size} documents"
        summary.heading.toolTipText = documents.joinToString("  |  ") { it.metadata }
        version.text = document?.version
        version.toolTipText = document?.version?.let { "Version $it" }
        version.isVisible = version.text != null
        server.text = servers.singleOrNull() ?: "${servers.size} servers"
        server.toolTipText = servers.joinToString()
        cards.show(this, "summary")
    }

    private fun confirmClear() =
        JOptionPane.showConfirmDialog(
            this,
            "Clear all loaded requests and parameter edits?",
            "Clear log",
            JOptionPane.OK_CANCEL_OPTION,
        ) == JOptionPane.OK_OPTION
}
