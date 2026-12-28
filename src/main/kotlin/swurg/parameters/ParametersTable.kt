package swurg.parameters

import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
import swurg.parameters.replacement.ReplacementBlock
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.MISSING_VALUE
import swurg.ui.tables.TablePanel
import java.awt.Component
import javax.swing.JTable

internal fun parametersTable(
    model: ParametersTableModel,
    swingUtils: SwingUtils,
    logging: Logging,
) = TablePanel(
    model,
    swingUtils,
    logging,
    "parameter",
    ParameterColumn.LOCATION.title,
    ParameterColumn.TYPE.title,
    ParameterColumn.DATA_TYPE.title,
).apply {
    table.installParameterTypeRenderer()
    table.getColumn(REPLACEMENT_TITLE).cellRenderer = ReplacementRenderer(model)
}

private class ReplacementRenderer(
    private val model: ParametersTableModel,
) : AccentRenderer({ FlatIconColors.ACTIONS_BLUE }) {
    override fun getTableCellRendererComponent(
        table: JTable,
        value: Any?,
        isSelected: Boolean,
        hasFocus: Boolean,
        row: Int,
        column: Int,
    ): Component {
        super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
        val block = model.replacementBlockAt(table.convertRowIndexToModel(row))
        isEnabled = block == null
        if (block != null) text = MISSING_VALUE
        toolTipText =
            when (block) {
                ReplacementBlock.PATH_PARAMETER -> "Path parameters are part of the endpoint. Their values are never replaced."
                ReplacementBlock.UNSUPPORTED_TYPE -> "Automatic replacement is unavailable for this parameter type."
                ReplacementBlock.UNRESOLVED_PATH -> "The parser could not fill in a path parameter for this request."
                ReplacementBlock.REPEATED_NAME -> "This field or a parent key is repeated in the same location. All copies are skipped."
                ReplacementBlock.CONFLICTING_VALUES -> "Loaded requests for this endpoint have different preview values for this field."
                null -> if (value == null) "Double-click to enter a replacement value." else "Clear the cell to remove the rule."
            }
        return this
    }
}
