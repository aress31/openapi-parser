package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import javax.swing.event.TableModelEvent
import javax.swing.table.AbstractTableModel

internal abstract class AnnotatedTableModel(
    vararg columns: String,
) : AbstractTableModel() {
    val columnDescriptions = columns.toList()

    override fun getColumnCount() = columnDescriptions.size

    // Swing uses short headings. CSV exports keep the full descriptions.
    override fun getColumnName(column: Int) = columnDescriptions[column].substringBefore(" (")

    override fun getColumnClass(columnIndex: Int): Class<*> = if (columnIndex == 0) Int::class.javaObjectType else String::class.java

    open fun filterValuesAt(
        row: Int,
        column: Int,
    ): Set<String> = setOf(getValueAt(row, column).toString())

    abstract fun highlightAt(row: Int): HighlightColor?

    abstract fun setHighlight(
        row: Int,
        color: HighlightColor,
    )

    fun onRowsChanged(listener: () -> Unit) {
        addTableModelListener { event ->
            if (event.column == TableModelEvent.ALL_COLUMNS) listener()
        }
    }
}
