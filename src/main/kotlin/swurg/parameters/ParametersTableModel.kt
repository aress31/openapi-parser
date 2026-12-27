package swurg.parameters

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.params.HttpParameter
import swurg.ui.tables.AnnotatedTableModel
import javax.swing.event.TableModelEvent

private const val EDITED_VALUE_COLUMN = 4

internal class ParametersTableModel(
    private val replacements: ParameterReplacements,
) : AnnotatedTableModel(
        "#",
        "Parameter",
        "Type (BODY, COOKIE, URL)",
        "Parsed Value (Example Value or Data type)",
        "Edited Value",
    ) {
    private val highlights = mutableMapOf<Int, HighlightColor>()
    private var parameters = emptyList<HttpParameter>()

    override fun getRowCount() = parameters.size

    fun parameterAt(row: Int) = parameters[row]

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val parameter = parameters[rowIndex]
        return when (columnIndex) {
            0 -> rowIndex
            1 -> parameter.name()
            2 -> parameter.type().toString()
            3 -> parameter.value()
            EDITED_VALUE_COLUMN -> replacements[parameter]
            else -> error("Invalid column index: $columnIndex")
        }
    }

    override fun isCellEditable(
        rowIndex: Int,
        columnIndex: Int,
    ) = columnIndex == EDITED_VALUE_COLUMN

    override fun setValueAt(
        value: Any?,
        rowIndex: Int,
        columnIndex: Int,
    ) {
        require(isCellEditable(rowIndex, columnIndex)) { "Invalid column index: $columnIndex" }
        replacements[parameters[rowIndex]] = value?.toString()
        fireTableCellUpdated(rowIndex, columnIndex)
    }

    override fun highlightAt(row: Int) = highlights[row] ?: HighlightColor.NONE

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        if (color == HighlightColor.NONE) highlights.remove(row) else highlights[row] = color
    }

    fun clearEdits() {
        replacements.clearEdits()
        if (parameters.isNotEmpty()) fireTableChanged(TableModelEvent(this, 0, parameters.lastIndex, EDITED_VALUE_COLUMN))
    }

    fun updateParameters(parameters: List<HttpParameter>) {
        replacements.clearEdits()
        highlights.clear()
        this.parameters = parameters
        fireTableDataChanged()
    }
}
