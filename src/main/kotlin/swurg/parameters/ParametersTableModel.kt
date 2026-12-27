package swurg.parameters

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.params.HttpParameter
import swurg.openapi.DocumentSource
import swurg.ui.tables.AnnotatedTableModel

private const val EDITED_VALUE_COLUMN = 4

internal class ParametersTableModel(
    private val liveReplacements: ParameterReplacements,
) : AnnotatedTableModel(
        "#",
        "Parameter",
        "Type (BODY, COOKIE, URL)",
        "Parsed Value (Example Value or Data type)",
        "Edited Value",
    ) {
    private val highlights = mutableMapOf<Int, HighlightColor>()
    private var parameters = emptyList<HttpParameter>()
    private var source: DocumentSource? = null

    var replacements = liveReplacements
        private set

    override fun getRowCount() = parameters.size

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

    fun updateParameters(
        parameters: List<HttpParameter>,
        source: DocumentSource?,
    ) {
        replacements.clearEdits()
        if (this.source != source) {
            // Sample edits and tool selections must never reach the live HTTP handler.
            replacements = if (source == DocumentSource.EXAMPLE) ParameterReplacements() else liveReplacements
            this.source = source
        }
        highlights.clear()
        this.parameters = parameters
        fireTableDataChanged()
    }
}
