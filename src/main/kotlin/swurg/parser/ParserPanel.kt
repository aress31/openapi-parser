package swurg.parser

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.extras.components.FlatSplitPane
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedDocument
import swurg.openapi.ParsedRequest
import swurg.parser.document.DocumentBar
import swurg.parser.document.DocumentLoader
import swurg.ui.components.EmptyState
import swurg.ui.components.confirmClear
import swurg.ui.tables.withEmptyState
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSplitPane

internal class ParserPanel(
    api: MontoyaApi,
    lifetime: Job,
    showParameters: (ParsedRequest) -> Unit,
    onRequestsChanged: (List<ParsedRequest>) -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParserTableModel()
    private val logging = api.logging()
    private val loader = DocumentLoader(lifetime, ::showDocument, ::showLoadFailure)

    private val errorLabel =
        JLabel("", JLabel.CENTER).styled(Styles.ERROR).apply {
            putClientProperty("html.disable", true)
            isVisible = false
        }
    private val documentBar =
        DocumentBar(api.persistence().preferences(), ::clearLog, onDismiss = { errorLabel.isVisible = false }) {
            loadResources(listOf(it))
        }
    private val operations = parserTable(api, tableModel, ::clearLog)
    private val preview = RequestPreview(api.userInterface(), showParameters)

    init {
        add(documentBar, BorderLayout.NORTH)
        add(splitPane().withEmptyState(tableModel, emptyState()))
        add(errorLabel, BorderLayout.SOUTH)
        operations.onSelectionChanged { row -> preview.entry = row?.let(tableModel::entryAt) }
        tableModel.onRowsChanged {
            documentBar.updateSummary(tableModel.documents, tableModel.servers)
            onRequestsChanged(tableModel.requests)
        }
    }

    fun loadResources(resources: List<String>) {
        loader.loadResources(resources) {
            errorLabel.isVisible = false
            documentBar.resource = it
        }
    }

    private fun showDocument(document: ParsedDocument) {
        tableModel.addDocument(document)
        with(operations.table) {
            if (selectedRow == -1 && rowCount > 0) setRowSelectionInterval(0, 0)
        }
        errorLabel.isVisible = false
    }

    private fun showLoadFailure(
        resource: String,
        cause: Exception,
    ) {
        val message = "Unable to read the OpenAPI resource: $resource"
        logging.logToError(message, cause)
        documentBar.showInput()
        with(errorLabel) {
            text = "$message. Check the extension's error log for details."
            isVisible = true
        }
    }

    private fun clearLog() {
        if (!confirmClear("Clear log", "Clear all loaded requests and replacement rules?")) return

        loader.cancelPending()
        tableModel.clear()
        errorLabel.isVisible = false
    }

    private fun splitPane(): JSplitPane {
        // Let resizeWeight control the initial split too.
        operations.preferredSize = operations.minimumSize
        preview.preferredSize = preview.minimumSize
        return FlatSplitPane().apply {
            style = Styles.SPLIT
            orientation = JSplitPane.VERTICAL_SPLIT
            topComponent = operations
            bottomComponent = preview
            resizeWeight = 0.6
            isOneTouchExpandable = true
        }
    }

    private fun emptyState(): EmptyState {
        val sample =
            JButton("Try a sample").apply {
                icon = themedIcon(Feather.FILE_TEXT)
                toolTipText = "Open the bundled Atlas Store API document"
                addActionListener { loader.loadSample() }
            }
        return EmptyState(
            "/images/empty-parser.svg",
            "Load an API document",
            "Open a JSON or YAML file or paste a URL above to\npreview the HTTP requests.",
            sample,
            "Swagger 2.0   ·   OpenAPI 3.0.x   ·   OpenAPI 3.1.x",
        )
    }
}
