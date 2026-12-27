package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.editor.EditorOptions
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.DocumentSource
import swurg.openapi.ParsedDocument
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.tables.TablePanel
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.GridLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSplitPane
import javax.swing.JTabbedPane

internal class ParserPanel(
    api: MontoyaApi,
    lifetime: Job,
    onRequestsChanged: (List<HttpRequestResponse>, DocumentSource?) -> Unit,
) : JPanel(BorderLayout()) {
    private val parserModel = ParserTableModel()
    private val log = api.logging()
    private val loader = DocumentLoader(lifetime, ::showDocument, ::showLoadFailure)

    private val resourceField = DocumentField(api.persistence().preferences())
    private val errorLabel =
        JLabel("", JLabel.CENTER).styled(Styles.ERROR).apply {
            putClientProperty("html.disable", true)
            isVisible = false
        }

    init {
        add(resourcePanel(), BorderLayout.NORTH)
        val cards = CardLayout()
        val content =
            JPanel(cards).apply {
                add(emptyState(), "empty")
                add(splitPane(api), "requests")
            }
        add(content)
        add(errorLabel, BorderLayout.SOUTH)
        parserModel.onRequestsChanged { requests, source ->
            val empty = requests.isEmpty()
            cards.show(content, if (empty) "empty" else "requests")
            if (empty) resourceField.metadata = null
            onRequestsChanged(requests, source)
        }
    }

    fun loadResources(resources: List<String>) {
        loader.loadResources(resources) { resourceField.text = it }
    }

    private fun showDocument(document: ParsedDocument) {
        parserModel.addDocument(document)
        resourceField.metadata = document.metadata
        errorLabel.isVisible = false
    }

    private fun showLoadFailure(
        resource: String,
        cause: Exception,
    ) {
        val message = "Unable to read the OpenAPI resource: $resource"
        log.logToError(message, cause)
        with(errorLabel) {
            text = "$message. Check the extension's error log for details."
            isVisible = true
        }
    }

    private fun resourcePanel() =
        JPanel(BorderLayout(8, 0)).styled(Styles.TOOLBAR).apply {
            add(JLabel("Document").apply { labelFor = resourceField }, BorderLayout.WEST)
            add(resourceField)
            val load =
                JButton("Load").styled(Styles.LOAD).apply {
                    isEnabled = false
                    addActionListener { loadResources(listOf(resourceField.text)) }
                }
            resourceField.addActionListener { load.doClick(0) }
            resourceField.onTextChange { load.isEnabled = it.isNotBlank() }

            val buttons =
                JPanel(GridLayout(1, 2, 8, 0)).apply {
                    add(JButton("Browse").styled(Styles.BUTTON).apply { addActionListener { resourceField.browse() } })
                    add(load)
                }
            add(buttons, BorderLayout.EAST)
        }

    private fun emptyState(): EmptyState {
        val sample =
            JButton("Try a sample").apply {
                icon = themedIcon(Feather.FILE_TEXT)
                toolTipText = "Open a bundled example with isolated parameter edits"
                addActionListener { loader.loadExampleIf { parserModel.rowCount == 0 } }
            }
        return EmptyState(
            "/images/empty-parser.svg",
            "Load an API document",
            "Choose a JSON or YAML file or paste a URL above to\npreview the HTTP requests.",
            sample,
            "Swagger 2.0   ·   OpenAPI 3.0.x   ·   OpenAPI 3.1.x",
        )
    }

    private fun splitPane(api: MontoyaApi): JSplitPane {
        val ui = api.userInterface()
        val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
        val table = TablePanel(parserModel, ui.swingUtils()) { ParserContextMenu(api, it, ::clearLog) }
        table.onSelectionChanged { row -> viewer.setRequest(row?.let(parserModel::requestAt)) }
        val tabs = JTabbedPane().styled(Styles.REQUEST_TABS).apply { addTab("Request", viewer.uiComponent()) }
        // Let resizeWeight control the initial split too.
        table.preferredSize = table.minimumSize
        tabs.preferredSize = tabs.minimumSize
        return JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs).styled(Styles.SPLIT).apply { resizeWeight = 0.6 }
    }

    private fun clearLog() {
        loader.cancelPending()
        parserModel.clear()
        errorLabel.isVisible = false
    }
}
