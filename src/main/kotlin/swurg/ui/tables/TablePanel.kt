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
import javax.swing.table.TableModel

internal class TablePanel<M : AnnotatedTableModel>(
    model: M,
    swingUtils: SwingUtils,
    contextMenu: (AnnotatedTable<M>) -> JPopupMenu = { JPopupMenu() },
) : JPanel(BorderLayout()) {
    private val table = AnnotatedTable(model, swingUtils)

    init {
        table.componentPopupMenu = contextMenu(table).withTableActions(table)
        add(FilterPanel(table.sorter), BorderLayout.NORTH)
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
    model: TableModel,
    emptyState: EmptyState,
): JPanel {
    val cards = CardLayout()
    return JPanel(cards).apply {
        add(emptyState, "empty")
        add(this@withEmptyState, "content")

        fun showCard() = cards.show(this, if (model.rowCount == 0) "empty" else "content")
        model.addTableModelListener { showCard() }
        showCard()
    }
}
