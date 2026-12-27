package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.swing.SwingUtils
import java.awt.BorderLayout
import java.io.IOException
import javax.swing.JFileChooser
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JOptionPane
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
        table.componentPopupMenu = contextMenu(table).apply { addTableActions() }
        add(FilterPanel(table.sorter), BorderLayout.NORTH)
        add(JScrollPane(table))
    }

    fun onSelectionChanged(action: (Int?) -> Unit) {
        table.selectionModel.addListSelectionListener { event ->
            if (!event.valueIsAdjusting) action(table.selectedModelRow)
        }
    }

    private fun JPopupMenu.addTableActions() {
        if (componentCount > 0) addSeparator()
        add(highlightMenu())
        item("Export to CSV", ::exportSelection)
    }

    private fun highlightMenu() =
        JMenu("Highlight").apply {
            for (color in HighlightColor.entries) {
                val item = add(color.displayName())
                item.isOpaque = true
                if (color != HighlightColor.NONE) table.applyHighlight(item, color)
                item.addActionListener {
                    table.selectedModelRows.forEach { table.tableModel.setHighlight(it, color) }
                    table.repaint()
                }
            }
        }

    private fun exportSelection() {
        val chooser = JFileChooser().apply { dialogTitle = "Specify a file to save the CSV data" }
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return
        try {
            table.tableModel.writeCsv(chooser.selectedFile, table.selectedModelRows)
        } catch (e: IOException) {
            JOptionPane.showMessageDialog(this, e.message, "CSV export failed", JOptionPane.ERROR_MESSAGE)
        }
    }
}

internal fun JPopupMenu.item(
    label: String,
    action: () -> Unit,
): JMenuItem = add(label).apply { addActionListener { action() } }
