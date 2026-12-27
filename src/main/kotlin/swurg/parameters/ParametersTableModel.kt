package swurg.parameters

import burp.api.montoya.core.HighlightColor
import swurg.openapi.ParameterTypes
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.ui.tables.AnnotatedTableModel
import swurg.ui.tables.ParameterColumn
import javax.swing.event.TableModelEvent

private val replacementColumn = ParameterColumn.entries.size + 1

internal class ParametersTableModel(
    private val replacements: ParameterReplacements,
) : AnnotatedTableModel("#", *ParameterColumn.titles, "Replacement Value") {
    private val highlights = mutableMapOf<Int, HighlightColor>()
    private var parameters = emptyList<Row>()

    var requestTypes: ParameterTypes? = null

    override fun getRowCount() = parameters.size

    fun parameterAt(row: Int) = parameters[row].key

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val row = parameters[rowIndex]
        val parameter = row.key
        return when (columnIndex) {
            0 -> rowIndex
            replacementColumn -> replacements[parameter]
            else -> ParameterColumn.entries[columnIndex - 1].value(parameter, requestTypes?.get(parameter) ?: row.types)
        }
    }

    override fun filterValuesAt(
        row: Int,
        column: Int,
    ): Set<String> {
        val parameter = parameters[row]
        return when (column) {
            ParameterColumn.DATA_TYPE.ordinal + 1 -> (requestTypes?.get(parameter.key) ?: parameter.types).ifEmpty { setOf("Unknown") }
            ParameterColumn.TYPE.ordinal + 1 -> setOf(parameter.key.type?.name ?: "No parameter type")
            else -> super.filterValuesAt(row, column)
        }
    }

    override fun isCellEditable(
        rowIndex: Int,
        columnIndex: Int,
    ) = columnIndex == replacementColumn && parameterAt(rowIndex).type.supportsReplacement

    override fun setValueAt(
        value: Any?,
        rowIndex: Int,
        columnIndex: Int,
    ) {
        if (!isCellEditable(rowIndex, columnIndex)) return
        val row = parameters[rowIndex]
        replacements.setRule(row.key, row.targets, value?.toString())
        fireTableCellUpdated(rowIndex, columnIndex)
    }

    override fun highlightAt(row: Int) = highlights[row] ?: HighlightColor.NONE

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        if (color == HighlightColor.NONE) highlights.remove(row) else highlights[row] = color
    }

    fun clearRules() {
        replacements.clearRules()
        if (parameters.isNotEmpty()) fireTableChanged(TableModelEvent(this, 0, parameters.lastIndex, replacementColumn))
    }

    fun updateParameters(requests: List<ParsedRequest>) {
        replacements.clearRules()
        highlights.clear()
        // A shared parameter can have different schema declarations across operations.
        val rows = linkedMapOf<RequestParameter, Row>()
        for (entry in requests) {
            val target = entry.request.target()
            for (parameter in entry.parameters) {
                val row = rows.getOrPut(parameter) { Row(parameter) }
                row.types += entry.types[parameter]
                if (parameter.type.supportsReplacement) row.targets += target
            }
        }
        parameters = rows.values.toList()
        fireTableDataChanged()
    }

    private class Row(
        val key: RequestParameter,
    ) {
        val types = linkedSetOf<String>()
        val targets = mutableSetOf<RequestTarget>()
    }
}
