package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.editor.EditorOptions
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.DocumentSource
import swurg.openapi.ParsedDocument
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.tables.TablePanel
import swurg.ui.tables.withEmptyState
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSplitPane

internal class ParserPanel(
    api: MontoyaApi,
    lifetime: Job,
    onRequestsChanged: (List<HttpRequestResponse>, DocumentSource?) -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParserTableModel()
    private val logging = api.logging()
    private val loader = DocumentLoader(lifetime, ::showDocument, ::showLoadFailure)

    private val documentBar = DocumentBar(api.persistence().preferences()) { loadResources(listOf(it)) }
    private val errorLabel =
        JLabel("", JLabel.CENTER).styled(Styles.ERROR).apply {
            putClientProperty("html.disable", true)
            isVisible = false
        }

    init {
        add(documentBar, BorderLayout.NORTH)
        add(splitPane(api).withEmptyState(tableModel, emptyState()))
        add(errorLabel, BorderLayout.SOUTH)
        tableModel.onRequestsChanged { requests, source ->
            if (requests.isEmpty()) documentBar.metadata = null
            onRequestsChanged(requests, source)
        }
    }

    fun loadResources(resources: List<String>) {
        loader.loadResources(resources) { documentBar.resource = it }
    }

    private fun showDocument(document: ParsedDocument) {
        tableModel.addDocument(document)
        documentBar.metadata = document.metadata
        errorLabel.isVisible = false
    }

    private fun showLoadFailure(
        resource: String,
        cause: Exception,
    ) {
        val message = "Unable to read the OpenAPI resource: $resource"
        logging.logToError(message, cause)
        with(errorLabel) {
            text = "$message. Check the extension's error log for details."
            isVisible = true
        }
    }

    private fun clearLog() {
        loader.cancelPending()
        tableModel.clear()
        errorLabel.isVisible = false
    }

    private fun splitPane(api: MontoyaApi): JSplitPane {
        val ui = api.userInterface()
        val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
        val table = TablePanel(tableModel, ui.swingUtils()) { ParserContextMenu(api, it, ::clearLog) }
        table.onSelectionChanged { row -> viewer.setRequest(row?.let(tableModel::requestAt)) }
        val tabs =
            FlatTabbedPane().apply {
                style = Styles.REQUEST_TABS
                tabHeight = 32
                addTab("Request", viewer.uiComponent())
            }
        // Let resizeWeight control the initial split too.
        table.preferredSize = table.minimumSize
        tabs.preferredSize = tabs.minimumSize
        return JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs).styled(Styles.SPLIT).apply { resizeWeight = 0.6 }
    }

    private fun emptyState(): EmptyState {
        val sample =
            JButton("Try a sample").apply {
                icon = themedIcon(Feather.FILE_TEXT)
                toolTipText = "Open a bundled example with isolated parameter edits"
                addActionListener { loader.loadExampleIf { tableModel.rowCount == 0 } }
            }
        return EmptyState(
            "/images/empty-parser.svg",
            "Load an API document",
            "Choose a JSON or YAML file or paste a URL above to\npreview the HTTP requests.",
            sample,
            "Swagger 2.0   ·   OpenAPI 3.0.x   ·   OpenAPI 3.1.x",
        )
    }
}
