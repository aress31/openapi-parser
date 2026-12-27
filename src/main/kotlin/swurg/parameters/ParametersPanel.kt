package swurg.parameters

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.swing.SwingUtils
import swurg.openapi.DocumentSource
import swurg.ui.components.EmptyState
import swurg.ui.tables.TablePanel
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.Dimension
import javax.swing.BorderFactory
import javax.swing.JCheckBox
import javax.swing.JEditorPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSplitPane

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "No supported parameters were found in this document."

internal class ParametersPanel(
    private val swingUtils: SwingUtils,
    private val liveReplacements: ParameterReplacements,
) : JPanel() {
    private val cards = CardLayout()
    private val emptyState = EmptyState("/images/empty-parameters.svg", "No parameters", NO_DOCUMENT)
    private var editor: ParameterEditor? = null

    init {
        layout = cards
        add(emptyState, "empty")
    }

    fun updateRequests(
        requests: List<HttpRequestResponse>,
        source: DocumentSource?,
    ) {
        val parameters = requests.distinctParameters()
        val nextSource = source?.takeIf { parameters.isNotEmpty() }
        if (editor?.source != nextSource) {
            editor?.let {
                it.replacements.clearEdits()
                remove(it)
            }
            editor = nextSource?.let(::createEditor)
        }
        editor?.model?.updateParameters(parameters)
        emptyState.message = if (source == null) NO_DOCUMENT else NO_PARAMETERS
        cards.show(this, if (editor == null) "empty" else "editor")
    }

    private fun createEditor(source: DocumentSource): ParameterEditor {
        // Sample edits and tool selections must never reach Burp's live HTTP handler.
        val replacements = if (source == DocumentSource.EXAMPLE) ParameterReplacements() else liveReplacements
        return ParameterEditor(source, replacements, swingUtils).also { add(it, "editor") }
    }
}

private val tools =
    listOf(
        ToolType.EXTENSIONS,
        ToolType.INTRUDER,
        ToolType.PROXY,
        ToolType.REPEATER,
        ToolType.SCANNER,
        ToolType.SEQUENCER,
        ToolType.TARGET,
    )

private class ParameterEditor(
    val source: DocumentSource,
    val replacements: ParameterReplacements,
    swingUtils: SwingUtils,
) : JPanel(BorderLayout()) {
    val model = ParametersTableModel(replacements)

    init {
        val table = TablePanel(model, swingUtils)
        val help =
            JScrollPane(helpPane()).apply {
                border = BorderFactory.createTitledBorder("How To")
                preferredSize = Dimension(300, 200)
            }
        val split =
            JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help).apply {
                resizeWeight = 0.75
                isOneTouchExpandable = true
            }
        add(replacements.scopePanel(), BorderLayout.NORTH)
        add(split)
    }

    private fun helpPane() =
        JEditorPane().apply {
            val help = checkNotNull(ParameterEditor::class.java.getResource("/howTo.html")) { "Missing parameter help" }
            // Burp can disable HTML again when applying its theme to the bundled help.
            putClientProperty("html.disable", null)
            addPropertyChangeListener("html.disable") {
                if (it.newValue == true) putClientProperty("html.disable", null)
            }
            contentType = "text/html"
            putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, true)
            isEditable = false
            text = help.readText()
            caretPosition = 0
        }

    private fun ParameterReplacements.scopePanel() =
        JPanel().apply {
            border = BorderFactory.createTitledBorder("Match/Replace Scope")
            for (tool in tools) {
                val checkBox = JCheckBox(tool.toolName(), tool.isInScope)
                checkBox.addItemListener { tool.isInScope = checkBox.isSelected }
                add(checkBox)
            }
        }
}
