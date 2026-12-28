package swurg.parameters

import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
import swurg.openapi.ParameterLocation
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
        isEnabled = table.isCellEditable(row, column)
        if (!isEnabled) {
            text = MISSING_VALUE
            toolTipText = "Read-only. Automatic replacement is unavailable for this parameter."
            return this
        }
        val parameter = model.parameterAt(table.convertRowIndexToModel(row))
        val action = if (value == null) "Double-click to enter a value." else "Clear the cell to remove the rule."
        toolTipText =
            when {
                parameter.location == ParameterLocation.HEADER -> "$action If copies of this header have different values, none change."
                parameter.type == HttpParameterType.JSON -> "$action If several JSON fields share this name, only the first can change."
                else -> action
            }
        return this
    }
}
