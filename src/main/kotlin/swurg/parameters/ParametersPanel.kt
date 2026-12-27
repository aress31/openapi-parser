package swurg.parameters

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.swing.SwingUtils
import swurg.openapi.DocumentSource
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.tables.TablePanel
import swurg.ui.tables.withEmptyState
import java.awt.BorderLayout
import java.awt.Dimension
import javax.swing.JEditorPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSplitPane

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "No supported parameters were found in this document."

internal class ParametersPanel(
    swingUtils: SwingUtils,
    liveReplacements: ParameterReplacements,
) : JPanel(BorderLayout()) {
    private val model = ParametersTableModel(liveReplacements)
    private val table = TablePanel(model, swingUtils)
    private val scope = ParameterScopeBar(model)
    private val emptyState = EmptyState("/images/empty-parameters.svg", "No parameters", NO_DOCUMENT)

    init {
        val content =
            JPanel(BorderLayout()).apply {
                add(scope, BorderLayout.NORTH)
                add(splitPane())
            }
        add(content.withEmptyState(model, emptyState))
    }

    fun updateRequests(
        requests: List<HttpRequestResponse>,
        source: DocumentSource?,
    ) {
        table.cancelEditing()
        emptyState.message = if (source == null) NO_DOCUMENT else NO_PARAMETERS
        model.updateParameters(requests.distinctParameters(), source)
        scope.refresh()
    }

    private fun splitPane(): JSplitPane {
        val help = JScrollPane(helpPane()).styled(Styles.SCROLL).apply { preferredSize = Dimension(300, 200) }
        return JSplitPane(JSplitPane.HORIZONTAL_SPLIT, table, help).styled(Styles.SPLIT).apply {
            resizeWeight = 0.75
            isOneTouchExpandable = true
        }
    }

    private fun helpPane() =
        JEditorPane().styled(Styles.HELP).apply {
            val help = checkNotNull(ParametersPanel::class.java.getResource("/howTo.html")) { "Missing parameter help" }
            // Allow HTML only for the bundled help, including after a look-and-feel change.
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
}
