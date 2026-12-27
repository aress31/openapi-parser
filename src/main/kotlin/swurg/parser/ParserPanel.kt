package swurg.parser

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.persistence.Preferences
import burp.api.montoya.ui.editor.EditorOptions
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.DocumentSource
import swurg.openapi.ParsedDocument
import swurg.ui.components.EmptyState
import swurg.ui.components.onTextChange
import swurg.ui.components.themedIcon
import swurg.ui.tables.TablePanel
import swurg.ui.tables.selectedModelRow
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import javax.swing.JButton
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSplitPane
import javax.swing.JTabbedPane
import javax.swing.JTextField
import javax.swing.UIManager
import javax.swing.border.EmptyBorder

internal class ParserPanel(
    api: MontoyaApi,
    lifetime: Job,
    onRequestsChanged: (List<HttpRequestResponse>, DocumentSource?) -> Unit,
) : JPanel(BorderLayout()) {
    private val parserModel = ParserTableModel()
    private val log = api.logging()
    private val loader = DocumentLoader(lifetime, ::showDocument, ::showLoadFailure)

    private val metadata = JLabel(UIManager.getIcon("OptionPane.informationIcon")).apply { isVisible = false }
    private val resourceField = JTextField()
    private val errorLabel =
        JLabel("", JLabel.CENTER).apply {
            putClientProperty("html.disable", true)
            border = EmptyBorder(5, 5, 5, 5)
            isVisible = false
        }

    init {
        add(resourcePanel { browseForDocument(api.persistence().preferences()) }, BorderLayout.NORTH)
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
            if (empty) metadata.isVisible = false
            onRequestsChanged(requests, source)
        }
    }

    fun loadResources(resources: List<String>) {
        loader.loadResources(resources) { resourceField.text = it }
    }

    private fun showDocument(document: ParsedDocument) {
        parserModel.addDocument(document)
        metadata.toolTipText = document.metadata
        metadata.isVisible = document.metadata.isNotBlank()
        errorLabel.isVisible = false
    }

    private fun showLoadFailure(
        resource: String,
        cause: Exception,
    ) {
        val message = "Unable to read the OpenAPI resource: $resource"
        log.logToError(message, cause)
        with(errorLabel) {
            foreground = UIManager.getColor("BurpPalette.red1")
            text = "$message. Check the extension's error log for details."
            isVisible = true
        }
    }

    private fun resourcePanel(onBrowse: () -> Unit) =
        JPanel(GridBagLayout()).apply {
            border = EmptyBorder(4, 5, 4, 5)
            add(JLabel("Parse from local file or URL:").apply { labelFor = resourceField })
            val field =
                GridBagConstraints().apply {
                    weightx = 1.0
                    insets = Insets(0, 5, 0, 0)
                    fill = GridBagConstraints.HORIZONTAL
                }
            add(resourceField, field)

            val load =
                JButton("Load").apply {
                    isEnabled = false
                    addActionListener { loadResources(listOf(resourceField.text)) }
                }
            resourceField.addActionListener { load.doClick(0) }
            resourceField.onTextChange { load.isEnabled = it.isNotBlank() }

            val browse = JButton("Browse").apply { addActionListener { onBrowse() } }
            add(
                JPanel().apply {
                    add(metadata)
                    add(browse)
                    add(load)
                },
            )
        }

    private fun browseForDocument(preferences: Preferences) {
        with(HistoryFileChooser(preferences)) {
            if (showOpenDialog(this@ParserPanel) == JFileChooser.APPROVE_OPTION) {
                resourceField.text = selectedFile.absolutePath
            }
        }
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
        val table =
            TablePanel(parserModel, ui.swingUtils()) {
                selectionModel.addListSelectionListener { event ->
                    if (!event.valueIsAdjusting) viewer.setRequest(selectedModelRow?.let(parserModel::requestAt))
                }
                componentPopupMenu = ParserContextMenu(api, this, parserModel, ::clearLog)
            }
        val tabs = JTabbedPane().apply { addTab("Request", viewer.uiComponent()) }
        // Let resizeWeight control the initial split too.
        table.preferredSize = table.minimumSize
        tabs.preferredSize = tabs.minimumSize
        return JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs).apply { resizeWeight = 0.6 }
    }

    private fun clearLog() {
        loader.cancelPending()
        parserModel.clear()
        errorLabel.isVisible = false
    }
}
