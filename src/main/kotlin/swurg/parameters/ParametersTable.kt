package swurg.parameters

import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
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
    table.getColumn(REPLACEMENT_TITLE).cellRenderer = ReplacementRenderer()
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
            text = MISSING_VALUE
            toolTipText = "Read-only. Automatic replacement is unavailable for this parameter type."
        }
        return this
    }
}
