package swurg.parser.document

import burp.api.montoya.persistence.Preferences
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.DocumentInfo
import swurg.ui.components.toolbarButton
import swurg.ui.tables.TableToolbar
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import java.awt.CardLayout
import javax.swing.JLabel
import javax.swing.JPanel

internal class DocumentBar(
    preferences: Preferences,
    onClear: () -> Unit,
    onDismiss: () -> Unit,
    onLoad: (String) -> Unit,
) : JPanel(CardLayout()) {
    private val cards get() = layout as CardLayout
    private val input =
        DocumentInput(
            preferences,
            onOpen = { resource ->
                showSummary()
                onLoad(resource)
            },
            onCancel = {
                onDismiss()
                showSummary()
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
        val clear = toolbarButton(Feather.TRASH_2, "Clear all requests and replacement rules", "Clear log", onClear)

        summary.apply {
            add(version, "wmax 140")
            add(server, "gapleft 10, wmin 0")
            addActions(addDocument, clear)
        }
        input.canCancel = false
        add(input, "input")
        add(summary, "summary")
    }

    fun showInput() = cards.show(this, "input")

    fun updateSummary(
        documents: Set<DocumentInfo>,
        servers: Set<String>,
    ) {
        input.canCancel = documents.isNotEmpty()
        if (!input.canCancel) return showInput()

        val document = documents.singleOrNull()
        summary.setHeading(document?.title ?: "${documents.size} documents", documents.joinToString("  |  ") { it.metadata })
        version.text = document?.version
        version.toolTipText = document?.version?.let { "Version $it" }
        version.isVisible = version.text != null
        server.text = servers.singleOrNull() ?: "${servers.size} servers"
        server.toolTipText = servers.joinToString()
        showSummary()
    }

    private fun showSummary() {
        if (input.canCancel) cards.show(this, "summary")
    }
}
