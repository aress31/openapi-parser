package swurg.parameters

import burp.api.montoya.core.HighlightColor
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.parameters.replacement.ParameterReplacements
import swurg.ui.tables.AnnotatedTableModel
import javax.swing.event.TableModelEvent

internal const val REPLACEMENT_TITLE = "Replacement Value"

internal class ParametersTableModel(
    private val replacements: ParameterReplacements,
) : AnnotatedTableModel(listOf("#") + ParameterColumn.entries.map(ParameterColumn::title) + REPLACEMENT_TITLE) {
    private val dataTypeColumn = findColumn(ParameterColumn.DATA_TYPE.title)
    private val replacementColumn = findColumn(REPLACEMENT_TITLE)
    private var parameters = emptyList<Row>()
    private var selectedRequest: ParsedRequest? = null
    private val Row.displayTypes get() = selectedRequest?.dataTypes?.get(key) ?: types

    override fun getRowCount() = parameters.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val row = parameters[rowIndex]
        val parameter = row.key
        return when (columnIndex) {
            0 -> rowIndex
            replacementColumn -> if (replacementBlockAt(rowIndex) == null) replacements[parameter] else null
            else -> ParameterColumn.entries[columnIndex - 1].value(parameter) { row.displayTypes }
        }
    }

    override fun filterValuesAt(
        row: Int,
        column: Int,
    ): Set<String> {
        if (column != dataTypeColumn) return super.filterValuesAt(row, column)
        return parameters[row].displayTypes.ifEmpty { super.filterValuesAt(row, column) }
    }

    override fun isCellEditable(
        rowIndex: Int,
        columnIndex: Int,
    ) = columnIndex == replacementColumn && replacementBlockAt(rowIndex) == null

    fun replacementBlockAt(row: Int) = replacements.blockFor(parameterAt(row), selectedRequest)

    override fun setValueAt(
        value: Any?,
        rowIndex: Int,
        columnIndex: Int,
    ) {
        if (!isCellEditable(rowIndex, columnIndex)) return
        replacements[parameterAt(rowIndex)] = value?.toString()
        fireReplacementsChanged()
    }

    override fun highlightAt(row: Int) = parameters[row].highlight

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        parameters[row].highlight = color
    }

    fun selectRequest(entry: ParsedRequest?): ((Int) -> Boolean)? {
        selectedRequest = entry
        val keys = entry?.dataTypes?.keys ?: return null
        return { row -> parameterAt(row) in keys }
    }

    fun clearRules() {
        replacements.clearRules()
        fireReplacementsChanged()
    }

    fun updateParameters(requests: List<ParsedRequest>) {
        replacements.reset(requests)
        selectedRequest = null
        // A shared parameter can have different schema declarations across operations.
        val rows = linkedMapOf<RequestParameter, Row>()
        for (entry in requests) {
            for ((parameter, types) in entry.dataTypes) {
                rows.getOrPut(parameter) { Row(parameter) }.types += types
            }
        }
        parameters = rows.values.toList()
        fireTableDataChanged()
    }

    private fun parameterAt(row: Int) = parameters[row].key

    // Several rows can display the same replacement.
    private fun fireReplacementsChanged() {
        if (parameters.isNotEmpty()) fireTableChanged(TableModelEvent(this, 0, parameters.lastIndex, replacementColumn))
    }

    private class Row(
        val key: RequestParameter,
    ) {
        val types = linkedSetOf<String>()
        var highlight = HighlightColor.NONE
    }
}
