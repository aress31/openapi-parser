package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.swing.SwingUtils
import swurg.ui.components.Styles
import swurg.ui.components.styled
import java.awt.BorderLayout
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane

internal class TablePanel<M : AnnotatedTableModel>(
    model: M,
    swingUtils: SwingUtils,
    contextMenu: (AnnotatedTable<M>) -> JPopupMenu = { JPopupMenu() },
) : JPanel(BorderLayout()) {
    private val table = AnnotatedTable(model, swingUtils)

    init {
        table.componentPopupMenu = contextMenu(table).styled(Styles.POPUP).apply { addTableActions() }
        add(FilterPanel(table.sorter), BorderLayout.NORTH)
        add(JScrollPane(table).styled(Styles.SCROLL))
    }

    fun onSelectionChanged(action: (Int?) -> Unit) {
        table.selectionModel.addListSelectionListener { event ->
            if (!event.valueIsAdjusting) action(table.selectedModelRow)
        }
    }

    private fun JPopupMenu.addTableActions() {
        if (componentCount > 0) addSeparator()
        add(highlightMenu())
        item("Export to CSV", table::exportCsv)
        components.filterIsInstance<JMenuItem>().forEach { it.styled(Styles.MENU_ITEM) }
    }

    private fun highlightMenu() =
        JMenu("Highlight").apply {
            popupMenu.styled(Styles.POPUP)
            for (color in HighlightColor.entries) {
                val item = add(color.displayName()).styled(Styles.MENU_ITEM)
                item.isOpaque = true
                if (color != HighlightColor.NONE) table.applyHighlight(item, color)
                item.addActionListener {
                    table.selectedModelRows.forEach { table.tableModel.setHighlight(it, color) }
                    table.repaint()
                }
            }
        }
}

internal fun JPopupMenu.item(
    label: String,
    action: () -> Unit,
): JMenuItem = add(label).apply { addActionListener { action() } }
