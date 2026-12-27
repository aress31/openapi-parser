package swurg.ui.tables

import burp.api.montoya.ui.swing.SwingUtils
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.styled
import java.awt.BorderLayout
import java.awt.CardLayout
import javax.swing.JComponent
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane

internal class TablePanel<M : AnnotatedTableModel>(
    tableModel: M,
    swingUtils: SwingUtils,
    rowName: String,
    vararg filterColumns: String,
    contextMenu: (AnnotatedTable<M>) -> JPopupMenu = { JPopupMenu() },
) : JPanel(BorderLayout()) {
    val table = AnnotatedTable(tableModel, swingUtils)
    val filters = FilterPanel(table, rowName, filterColumns)

    init {
        table.componentPopupMenu = contextMenu(table).withTableActions(table)
        add(filters, BorderLayout.NORTH)
        add(JScrollPane(table).styled(Styles.SCROLL))
    }

    fun onSelectionChanged(action: (Int?) -> Unit) {
        table.selectionModel.addListSelectionListener { event ->
            if (!event.valueIsAdjusting) action(table.selectedModelRow)
        }
    }

    fun cancelEditing() {
        table.cellEditor?.cancelCellEditing()
    }
}

// Use the model's row count so a filter with no matches leaves the filter field visible.
internal fun JComponent.withEmptyState(
    tableModel: AnnotatedTableModel,
    emptyState: EmptyState,
): JPanel {
    val cards = CardLayout()
    return JPanel(cards).apply {
        add(emptyState, "empty")
        add(this@withEmptyState, "content")

        fun showCard() = cards.show(this, if (tableModel.rowCount == 0) "empty" else "content")
        tableModel.onRowsChanged(::showCard)
        showCard()
    }
}
