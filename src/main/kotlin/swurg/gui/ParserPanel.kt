package swurg.gui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.ui.editor.EditorOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.kordamp.ikonli.feather.Feather
import swurg.gui.components.HistoryFileChooser
import swurg.gui.components.onTextChange
import swurg.gui.tables.ParserTableModel
import swurg.gui.tables.TablePanel
import swurg.parser.loadDocument
import swurg.parser.loadExample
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
    private val api: MontoyaApi,
    private val model: ParserTableModel,
    private val loader: CoroutineScope,
) : JPanel(BorderLayout()) {
    private val loadOrder = Mutex()
    private val metadata = JLabel(UIManager.getIcon("OptionPane.informationIcon")).apply { isVisible = false }
    private val resourceField = JTextField()
    private val errorLabel =
        JLabel("", JLabel.CENTER).apply {
            putClientProperty("html.disable", true)
            border = EmptyBorder(5, 5, 5, 5)
            isVisible = false
        }

    private var errorMessage: String?
        get() = errorLabel.text.takeIf { errorLabel.isVisible }
        set(value) {
            with(errorLabel) {
                foreground = UIManager.getColor("BurpPalette.red1")
                text = value
                isVisible = value != null
            }
        }

    init {
        add(resourcePanel(), BorderLayout.NORTH)
        val cards = CardLayout()
        val content =
            JPanel(cards).apply {
                add(emptyState(), "empty")
                add(splitPane(), "requests")
            }
        add(content)
        add(errorLabel, BorderLayout.SOUTH)
        model.addTableModelListener {
            val empty = model.rowCount == 0
            cards.show(content, if (empty) "empty" else "requests")
            if (empty) metadata.isVisible = false
        }
    }

    fun loadResources(resources: List<String>) {
        if (resources.isEmpty()) return
        loader.launch {
            resourceField.text = resources.last()
            // Preserve submission order across file, URL and context menu imports.
            loadOrder.withLock {
                for (resource in resources) load(resource)
            }
        }
    }

    private suspend fun load(resource: String? = null) {
        val example = resource == null
        try {
            val document =
                runInterruptible(Dispatchers.IO) {
                    if (resource == null) loadExample() else loadDocument(resource)
                }
            model.addDocument(document.entries, example)
            with(metadata) {
                toolTipText = document.metadata
                isVisible = document.metadata.isNotBlank()
            }
            errorMessage = null
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            val message = "Unable to read the OpenAPI resource: ${resource ?: "the bundled example"}"
            api.logging().logToError(message, e)
            errorMessage = "$message. Check the extension's error log for details."
        }
    }

    private fun resourcePanel() =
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

            val browse = JButton("Browse").apply { addActionListener { browseForDocument() } }
            add(
                JPanel().apply {
                    add(metadata)
                    add(browse)
                    add(load)
                },
            )
        }

    private fun browseForDocument() {
        with(HistoryFileChooser(api.persistence().preferences())) {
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
                addActionListener { loadSample() }
            }
        return EmptyState(
            "/images/empty-parser.svg",
            "Load an API document",
            "Choose a JSON or YAML file or paste a URL above to\npreview the HTTP requests.",
            sample,
            "Swagger 2.0   ·   OpenAPI 3.0.x   ·   OpenAPI 3.1.x",
        )
    }

    private fun loadSample() {
        loader.launch {
            loadOrder.withLock {
                if (model.rowCount == 0) load()
            }
        }
    }

    private fun splitPane(): JSplitPane {
        val viewer = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY)
        val table = TablePanel.forParser(model, api, viewer, ::clearLog)
        val tabs = JTabbedPane().apply { addTab("Request", viewer.uiComponent()) }
        // Let resizeWeight control the initial split too.
        table.preferredSize = table.minimumSize
        tabs.preferredSize = tabs.minimumSize
        return JSplitPane(JSplitPane.VERTICAL_SPLIT, table, tabs).apply { resizeWeight = 0.6 }
    }

    private fun clearLog() {
        // Cancel in-flight and queued imports while keeping the scope available for new loads.
        loader.coroutineContext.cancelChildren()
        model.clear()
        errorMessage = null
    }
}
