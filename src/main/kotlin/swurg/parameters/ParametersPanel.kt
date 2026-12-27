package swurg.parameters

import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.confirmClear
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.ParameterColumn
import swurg.ui.tables.ParameterTypeRenderer
import swurg.ui.tables.TablePanel
import swurg.ui.tables.withEmptyState
import java.awt.BorderLayout
import java.awt.Component
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JTable
import javax.swing.SwingConstants

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "The loaded requests have no parameters."

internal class ParametersPanel(
    swingUtils: SwingUtils,
    replacements: ParameterReplacements,
    showParser: () -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParametersTableModel(replacements)
    private val parameters =
        TablePanel(
            tableModel,
            swingUtils,
            "parameter",
            ParameterColumn.LOCATION.title,
            ParameterColumn.TYPE.title,
            ParameterColumn.DATA_TYPE.title,
        )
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
        parameters.table.getColumn(ParameterColumn.TYPE.title).cellRenderer = ParameterTypeRenderer()
        parameters.table.getColumn("Replacement Value").cellRenderer = ReplacementRenderer()
        parameters.filters.addChip(requestFilter)
        val ruleCount = JLabel().styled(Styles.MUTED).apply { toolTipText = "Includes rules hidden by filters" }
        parameters.filters.addCount(ruleCount)
        val toolbar = ParameterToolbar(replacements, ::clearRules)

        fun updateCount() {
            val count = replacements.ruleCount
            val label = if (count == 1) "1 rule" else "$count rules"
            ruleCount.text = if (parameters.table.sorter.rowFilter == null) label else "$label total"
            toolbar.clearButton.isEnabled = count > 0
        }
        tableModel.addTableModelListener { updateCount() }
        parameters.table.sorter.addRowSorterListener { updateCount() }
        updateCount()

        val content =
            JPanel(BorderLayout()).apply {
                add(toolbar, BorderLayout.NORTH)
                add(parameters)
                add(footer(), BorderLayout.SOUTH)
            }
        add(content.withEmptyState(tableModel, emptyState))
    }

    fun updateRequests(requests: List<ParsedRequest>) {
        parameters.cancelEditing()
        clearRequestFilter()
        emptyState.message = if (requests.isEmpty()) NO_DOCUMENT else NO_PARAMETERS
        tableModel.updateParameters(requests)
    }

    fun showParametersFor(entry: ParsedRequest) {
        val request = entry.request
        val keys = entry.parameters.toSet()
        tableModel.requestTypes = entry.types
        requestFilter.text = "${request.method()} ${request.pathWithoutQuery()}"
        requestFilter.isVisible = true
        parameters.filters.restrictTo { tableModel.parameterAt(it) in keys }
    }

    private fun clearRules() {
        if (!confirmClear("Clear all rules", "Clear all replacement rules, including those hidden by filters?")) return

        parameters.cancelEditing()
        tableModel.clearRules()
    }

    private fun clearRequestFilter() {
        requestFilter.isVisible = false
        tableModel.requestTypes = null
        parameters.filters.restrictTo(null)
    }

    private fun footer() =
        JLabel(
            "Select tools to replace URL, BODY and COOKIE values on send. All other parameters are read-only.",
        ).styled(Styles.STATUS).apply {
            icon = themedIcon(Feather.INFO)
            toolTipText =
                "Rules apply to matching loaded endpoints, even when filtered out. Adding or removing requests clears all rules."
        }
}

private class ReplacementRenderer : AccentRenderer({ FlatIconColors.ACTIONS_BLUE }) {
    override fun getTableCellRendererComponent(
        table: JTable,
        value: Any?,
        isSelected: Boolean,
        hasFocus: Boolean,
        row: Int,
        column: Int,
    ): Component {
        super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
        isEnabled = table.isCellEditable(row, column)
        if (isEnabled) {
            toolTipText = "Double-click to set a replacement. Clear the cell to remove the rule."
        } else {
            text = "Read-only"
            toolTipText = "Read-only. Montoya currently supports automatic parameter replacement for URL, BODY and COOKIE only."
        }
        return this
    }
}
