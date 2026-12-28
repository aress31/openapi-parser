package swurg.parameters

import com.formdev.flatlaf.extras.components.FlatTable
import swurg.openapi.ParsedRequest
import javax.swing.table.AbstractTableModel

internal class ParameterPreview : FlatTable() {
    private val rows = PreviewModel()

    var entry: ParsedRequest? by rows::entry

    init {
        model = rows
        installParameterTypeRenderer()
    }

    private class PreviewModel : AbstractTableModel() {
        var entry: ParsedRequest? = null
            set(value) {
                field = value
                fireTableDataChanged()
            }

        override fun getRowCount() = entry?.parameters?.size ?: 0

        override fun getColumnCount() = ParameterColumn.entries.size

        override fun getColumnName(column: Int) = ParameterColumn.entries[column].title

        override fun getColumnClass(columnIndex: Int) = String::class.java

        override fun getValueAt(
            rowIndex: Int,
            columnIndex: Int,
        ): String? {
            val request = checkNotNull(entry)
            val parameter = request.parameters[rowIndex]
            return ParameterColumn.entries[columnIndex].value(parameter) { request.dataTypes.getValue(parameter) }
        }
    }
}
