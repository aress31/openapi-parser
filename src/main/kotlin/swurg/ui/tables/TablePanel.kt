package swurg.ui.tables

import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import swurg.ui.components.EmptyState
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import java.awt.BorderLayout
import java.awt.CardLayout
import javax.swing.JComponent
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer

internal class TablePanel<M : AnnotatedTableModel>(
    tableModel: M,
    swingUtils: SwingUtils,
    logging: Logging,
    rowName: String,
    vararg filterColumns: String,
    contextMenu: (AnnotatedTable<M>) -> JPopupMenu = { JPopupMenu() },
) : JPanel(BorderLayout()) {
    val table = AnnotatedTable(tableModel, swingUtils)
    val filters = FilterPanel(table, rowName, filterColumns)

    init {
        table.componentPopupMenu = contextMenu(table).withTableActions(table, logging)
        add(filters, BorderLayout.NORTH)
        add(table.styledScrollPane())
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

internal fun JTable.styledScrollPane(): JScrollPane {
    styled(Styles.TABLE)
    tableHeader.styled(Styles.HEADER)
    // Render literal HTML in descriptions and parameter values as plain text.
    setDefaultRenderer(String::class.java, DefaultTableCellRenderer().apply { putClientProperty("html.disable", true) })
    return JScrollPane(this).styled(Styles.SCROLL)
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
