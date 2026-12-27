package swurg.gui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameter
import swurg.parameters.ParameterReplacements
import swurg.parameters.parameterKey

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

    fun setRequests(requests: List<HttpRequestResponse>) {
        replacements.clearEdits()
        highlights.clear()
        parameters =
            requests
                .asSequence()
                .flatMap { it.request().parameters() }
                .map { it.parameterKey() }
                .distinct()
                .toList()
        fireTableDataChanged()
    }

    override fun getRowCount() = parameters.size

    override fun isCellEditable(
        rowIndex: Int,
        columnIndex: Int,
    ) = columnIndex == 4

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
            4 -> replacements.editedValue(parameter)
            else -> error("Invalid column index: $columnIndex")
        }
    }

    override fun setValueAt(
        value: Any?,
        rowIndex: Int,
        columnIndex: Int,
    ) {
        require(isCellEditable(rowIndex, columnIndex)) { "Invalid column index: $columnIndex" }
        replacements.setEditedValue(parameters[rowIndex], value?.toString().orEmpty())
        fireTableCellUpdated(rowIndex, columnIndex)
    }

    override fun highlightAt(row: Int) = highlights[row] ?: HighlightColor.NONE

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        if (color == HighlightColor.NONE) highlights.remove(row) else highlights[row] = color
    }
}
