package swurg.parameters

import burp.api.montoya.core.HighlightColor
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.parameters.replacement.ParameterReplacements
import swurg.parameters.replacement.RequestTarget
import swurg.parameters.replacement.supportsReplacement
import swurg.parameters.replacement.target
import swurg.ui.tables.AnnotatedTableModel
import javax.swing.event.TableModelEvent

internal class ParametersTableModel(
    private val replacements: ParameterReplacements,
) : AnnotatedTableModel("#", *ParameterColumn.titles, REPLACEMENT_TITLE) {
    private val replacementColumn = columnCount - 1
    private var parameters = emptyList<Row>()
    private var requestTypes: Map<RequestParameter, Set<String>>? = null
    private val Row.displayTypes get() = requestTypes?.get(key) ?: types

    override fun getRowCount() = parameters.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val row = parameters[rowIndex]
        val parameter = row.key
        return when (columnIndex) {
            0 -> rowIndex
            replacementColumn -> replacements[parameter]
            else -> ParameterColumn.entries[columnIndex - 1].value(parameter) { row.displayTypes }
        }
    }

    override fun filterValuesAt(
        row: Int,
        column: Int,
    ): Set<String> {
        val parameter = parameters[row]
        return when (column) {
            ParameterColumn.DATA_TYPE.ordinal + 1 -> parameter.displayTypes.ifEmpty { setOf(UNKNOWN_DATA_TYPE) }
            ParameterColumn.TYPE.ordinal + 1 -> setOf(parameter.key.type?.name ?: "No parameter type")
            else -> super.filterValuesAt(row, column)
        }
    }

    override fun isCellEditable(
        rowIndex: Int,
        columnIndex: Int,
    ) = columnIndex == replacementColumn && parameters[rowIndex].key.type.supportsReplacement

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

    override fun highlightAt(row: Int) = parameters[row].highlight

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        parameters[row].highlight = color
    }

    fun selectRequest(entry: ParsedRequest?): ((Int) -> Boolean)? {
        requestTypes = entry?.dataTypes
        val keys = requestTypes?.keys ?: return null
        return { row -> parameters[row].key in keys }
    }

    fun clearRules() {
        replacements.clearRules()
        if (parameters.isNotEmpty()) fireTableChanged(TableModelEvent(this, 0, parameters.lastIndex, replacementColumn))
    }

    fun updateParameters(requests: List<ParsedRequest>) {
        replacements.clearRules()
        // A shared parameter can have different schema declarations across operations.
        val rows = linkedMapOf<RequestParameter, Row>()
        for (entry in requests) {
            val target = entry.request.target()
            for ((parameter, types) in entry.dataTypes) {
                val row = rows.getOrPut(parameter) { Row(parameter) }
                row.types += types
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
        var highlight = HighlightColor.NONE
    }
}
