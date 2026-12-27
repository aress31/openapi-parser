package swurg.parser.document

import burp.api.montoya.persistence.Preferences
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.DocumentInfo
import swurg.ui.components.Toolbar
import swurg.ui.components.plainText
import swurg.ui.components.toolbarButton
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import java.awt.CardLayout
import javax.swing.JLabel
import javax.swing.JPanel

private const val DOCUMENT_TITLE = "API document"

internal class DocumentBar(
    preferences: Preferences,
    onClear: () -> Unit,
    onLoad: (String) -> Unit,
) : JPanel(CardLayout()) {
    private val cards get() = layout as CardLayout
    private val input = DocumentInput(preferences, onOpen = onLoad, onCancel = ::showSummary)
    private val summary = Toolbar(DOCUMENT_TITLE, Feather.FILE_TEXT)
    private val version = JLabel().plainText().styled(Styles.VERSION)
    private val server = JLabel().plainText().styled(Styles.MUTED)

    var resource: String by input::resource

    init {
        val addDocument =
            toolbarButton(Feather.PLUS, "Add another API document", "Add document…") {
                showInput()
                input.startAdding()
            }
        val clear = toolbarButton(Feather.TRASH_2, "Clear all requests and replacement rules", "Clear log", onClear)

        summary.apply {
            add(version, "wmax 140, gapright ${Styles.CONTROL_GAP}")
            add(server, "wmin 0")
            addActions(addDocument, clear)
        }
        add(input, "input")
        add(summary, "summary")
    }

    fun updateSummary(
        documents: Set<DocumentInfo>,
        servers: Set<String>,
    ) {
        input.canCancel = documents.isNotEmpty()
        if (!input.canCancel) return showInput()

        val document = documents.singleOrNull()
        val heading = if (document == null) "${documents.size} documents" else document.title ?: DOCUMENT_TITLE
        summary.setHeading(heading, documents.joinToString("  |  ", transform = DocumentInfo::tooltip))
        version.text = document?.version
        version.toolTipText = document?.version?.let { "Version $it" }
        version.isVisible = version.text != null
        server.text = servers.singleOrNull() ?: "${servers.size} servers"
        server.toolTipText = servers.joinToString()
        showSummary()
    }

    private fun showInput() = cards.show(this, "input")

    private fun showSummary() {
        if (input.canCancel) cards.show(this, "summary")
    }
}

private val DocumentInfo.tooltip: String
    get() =
        listOfNotNull(
            specification?.let { "OpenAPI $it" },
            title?.let { "Title: $it" },
            version?.let { "Version: $it" },
            schemaDialect?.let { "JSON Schema Dialect: $it" },
            documentationUrl?.let { "Documentation: $it" },
        ).joinToString(" · ")
