package swurg.parameters

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.confirmClear
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.TablePanel
import swurg.ui.tables.withEmptyState
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.SwingConstants

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "No supported parameters were found in the loaded requests."

internal class ParametersPanel(
    swingUtils: SwingUtils,
    replacements: ParameterReplacements,
    showParser: () -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParametersTableModel(replacements)
    private val parameters = TablePanel(tableModel, swingUtils, "parameter", filterColumn = "Type")
    private val emptyState =
        EmptyState(
            "/images/empty-parameters.svg",
            "No parameters",
            NO_DOCUMENT,
            JButton("Go to Parser").apply { addActionListener { showParser() } },
        )
    private val requestFilter =
        toolbarButton(Feather.X, "Remove request filter") { clearRequestFilter() }.apply {
            horizontalTextPosition = SwingConstants.LEADING
            isVisible = false
        }

    init {
        parameters.table.getColumn("Edited Value").cellRenderer = AccentRenderer { FlatIconColors.ACTIONS_BLUE }
        parameters.filters.add(requestFilter, "wmax 310")
        val editCount = JLabel().styled(Styles.MUTED).apply { toolTipText = "Includes edits hidden by filters" }
        parameters.filters.addCount(editCount)
        val toolbar = ParameterToolbar(replacements, ::clearEdits)

        fun updateEdits() {
            val edits = replacements.editCount
            val label = if (edits == 1) "1 edit" else "$edits edits"
            editCount.text = if (parameters.table.sorter.rowFilter == null) label else "$label total"
            toolbar.clearButton.isEnabled = edits > 0
        }
        tableModel.addTableModelListener { updateEdits() }
        parameters.table.sorter.addRowSorterListener { updateEdits() }
        updateEdits()

        val content =
            JPanel(BorderLayout()).apply {
                add(toolbar, BorderLayout.NORTH)
                add(parameters)
                add(footer(), BorderLayout.SOUTH)
            }
        add(content.withEmptyState(tableModel, emptyState))
    }

    fun updateRequests(requests: List<HttpRequestResponse>) {
        parameters.cancelEditing()
        clearRequestFilter()
        emptyState.message = if (requests.isEmpty()) NO_DOCUMENT else NO_PARAMETERS
        tableModel.updateParameters(requests.distinctParameters())
    }

    fun showParametersFor(request: HttpRequest) {
        val keys = request.parameters().mapTo(hashSetOf()) { it.parameterKey() }
        requestFilter.text = "${request.method()} ${request.pathWithoutQuery()}"
        requestFilter.isVisible = true
        parameters.filters.restrictTo { tableModel.parameterAt(it) in keys }
    }

    private fun clearEdits() {
        if (!confirmClear("Clear all edits", "Clear all parameter edits, including those hidden by filters?")) return

        parameters.cancelEditing()
        tableModel.clearEdits()
    }

    private fun clearRequestFilter() {
        requestFilter.isVisible = false
        parameters.filters.restrictTo(null)
    }

    private fun footer() =
        JLabel(
            "Edits apply across hosts by name, type and original value. Adding or removing requests clears all edits.",
        ).styled(Styles.STATUS).apply {
            icon = themedIcon(Feather.INFO)
            toolTipText = "Double-click an Edited Value cell to change it. Clear the cell to revert."
        }
}
