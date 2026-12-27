package swurg.parameters

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.swing.SwingUtils
import swurg.openapi.DocumentSource
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.tables.TablePanel
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.Dimension
import java.awt.FlowLayout
import javax.swing.JCheckBox
import javax.swing.JEditorPane
import javax.swing.JLabel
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
        val help = JScrollPane(helpPane()).styled(Styles.SCROLL).apply { preferredSize = Dimension(300, 200) }
        val split =
            JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help).styled(Styles.SPLIT).apply {
                resizeWeight = 0.75
                isOneTouchExpandable = true
            }
        add(replacements.scopePanel(), BorderLayout.NORTH)
        add(split)
    }

    private fun helpPane() =
        JEditorPane().styled(Styles.HELP).apply {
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

    private fun ParameterReplacements.scopePanel(): JScrollPane {
        val scope =
            JPanel(FlowLayout(FlowLayout.LEADING, 8, 0)).apply {
                add(JLabel("Match/Replace Scope").styled(Styles.SCOPE))
                for (tool in tools) {
                    val checkBox = JCheckBox(tool.toolName(), tool.isInScope).styled(Styles.CHECKBOX)
                    checkBox.addItemListener { tool.isInScope = checkBox.isSelected }
                    add(checkBox)
                }
            }
        return object : JScrollPane(scope, VERTICAL_SCROLLBAR_NEVER, HORIZONTAL_SCROLLBAR_AS_NEEDED) {
            override fun getPreferredSize(): Dimension =
                super.getPreferredSize().apply {
                    if (width > this@ParameterEditor.width) height += horizontalScrollBar.preferredSize.height
                }
        }.styled(Styles.SCOPE_BAR)
    }
}
