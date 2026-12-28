package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import javax.swing.event.TableModelEvent
import javax.swing.table.AbstractTableModel

internal abstract class AnnotatedTableModel(
    private val columns: List<String>,
) : AbstractTableModel() {
    private val rowListeners = mutableListOf<() -> Unit>()

    final override fun getColumnCount() = columns.size

    final override fun getColumnName(column: Int) = columns[column]

    final override fun getColumnClass(columnIndex: Int): Class<*> = if (columnIndex == 0) Int::class.javaObjectType else String::class.java

    open fun filterValuesAt(
        row: Int,
        column: Int,
    ): Set<String> = setOf(getValueAt(row, column)?.toString() ?: "N/A")

    abstract fun highlightAt(row: Int): HighlightColor

    abstract fun setHighlight(
        row: Int,
        color: HighlightColor,
    )

    final override fun fireTableChanged(event: TableModelEvent) {
        // Let JTable reconcile its selection and sorter before filters can trigger another sort.
        super.fireTableChanged(event)
        if (event.column == TableModelEvent.ALL_COLUMNS) rowListeners.forEach { it() }
    }

    fun onRowsChanged(listener: () -> Unit) {
        rowListeners += listener
    }
}
