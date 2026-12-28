package swurg.parser

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.extras.components.FlatSplitPane
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedDocument
import swurg.openapi.ParsedRequest
import swurg.parser.document.DocumentBar
import swurg.parser.document.DocumentLoader
import swurg.parser.document.DocumentSource
import swurg.ui.components.EmptyState
import swurg.ui.components.confirmDestructiveAction
import swurg.ui.components.showError
import swurg.ui.tables.withEmptyState
import swurg.ui.theme.Styles
import swurg.ui.theme.themedIcon
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JPanel
import javax.swing.JSplitPane

internal class ParserPanel(
    api: MontoyaApi,
    lifetime: Job,
    showParameters: (ParsedRequest) -> Unit,
    onRequestsChanged: (List<ParsedRequest>) -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParserTableModel()
    private val documentBar = DocumentBar(api.persistence().preferences(), ::clearLog) { loadResources(listOf(DocumentSource(it))) }
    private val loader =
        DocumentLoader(
            lifetime,
            api.logging(),
            onQueued = { documentBar.resource = it },
            onLoaded = ::showDocuments,
            onFailure = { showError("Document import failed", it) },
        )
    private val requests = parserTable(api, tableModel, ::clearLog)
    private val preview = RequestPreview(api.userInterface(), showParameters)

    init {
        add(documentBar, BorderLayout.NORTH)
        add(splitPane().withEmptyState(tableModel, emptyState()))
        requests.onSelectionChanged { row -> preview.entry = row?.let(tableModel::entryAt) }
        tableModel.onRowsChanged {
            documentBar.updateSummary(tableModel.documents, tableModel.hosts)
            onRequestsChanged(tableModel.requests)
        }
    }

    fun loadResources(resources: List<DocumentSource>) {
        loader.loadResources(resources)
    }

    private fun showDocuments(documents: List<ParsedDocument>) {
        tableModel.addDocuments(documents)
        with(requests.table) {
            if (selectedRow == -1 && rowCount > 0) setRowSelectionInterval(0, 0)
        }
    }

    private fun clearLog() {
        if (!confirmDestructiveAction("Clear log", "Clear all loaded requests and replacement rules?")) return

        loader.cancelPending()
        tableModel.clear()
    }

    private fun splitPane(): JSplitPane {
        // Let resizeWeight control the initial split too.
        requests.preferredSize = requests.minimumSize
        preview.preferredSize = preview.minimumSize
        return FlatSplitPane().apply {
            style = Styles.SPLIT
            orientation = JSplitPane.VERTICAL_SPLIT
            topComponent = requests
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
                addActionListener { loadResources(listOf(DocumentSource.sample)) }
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
