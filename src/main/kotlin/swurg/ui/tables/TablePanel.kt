package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.swing.SwingUtils
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Point
import java.awt.event.MouseEvent
import java.io.IOException
import javax.swing.JComponent
import javax.swing.JFileChooser
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.table.TableCellRenderer
import javax.swing.table.TableRowSorter

internal class TablePanel(
    private val tableModel: AnnotatedTableModel,
    private val swingUtils: SwingUtils,
    configureTable: JTable.() -> Unit = {},
) : JPanel(BorderLayout()) {
    private val table =
        object : JTable(tableModel) {
            override fun prepareRenderer(
                renderer: TableCellRenderer,
                row: Int,
                column: Int,
            ): Component {
                // Apply unselected colours before Swing paints selection and focus.
                if (renderer is DefaultTableCellRenderer) {
                    renderer.highlight(tableModel.highlightAt(convertRowIndexToModel(row)))
                }
                return super.prepareRenderer(renderer, row, column)
            }

            override fun getPopupLocation(event: MouseEvent?): Point? {
                if (event != null) {
                    val row = rowAtPoint(event.point)
                    if (row >= 0 && !isRowSelected(row)) setRowSelectionInterval(row, row)
                }
                return super.getPopupLocation(event)
            }
        }

    init {
        val sorter = TableRowSorter(tableModel).apply { sortsOnUpdates = true }
        // Keep descriptions and parameter values as plain text, even when they contain HTML.
        val textRenderer = DefaultTableCellRenderer().apply { putClientProperty("html.disable", true) }
        with(table) {
            getColumn("#").maxWidth = getFontMetrics(font).stringWidth("000000") + 10
            putClientProperty("terminateEditOnFocusLost", true)
            setDefaultRenderer(String::class.java, textRenderer)
            rowSorter = sorter
            configureTable()
        }
        installContextMenu(table.componentPopupMenu ?: JPopupMenu())
        add(FilterPanel(sorter), BorderLayout.NORTH)
        add(JScrollPane(table))
    }

    private fun installContextMenu(menu: JPopupMenu) {
        if (menu.componentCount > 0) menu.addSeparator()
        menu.add(highlightMenu())
        menu.item("Export to CSV", ::exportSelection)
        table.componentPopupMenu = menu
    }

    private fun highlightMenu() =
        JMenu("Highlight").apply {
            for (color in HighlightColor.entries) {
                val item = add(color.displayName())
                item.isOpaque = true
                if (color != HighlightColor.NONE) item.highlight(color)
                item.addActionListener {
                    table.selectedModelRows.forEach { tableModel.setHighlight(it, color) }
                    table.repaint()
                }
            }
        }

    private fun JComponent.highlight(highlight: HighlightColor?) {
        val color = highlight?.takeUnless { it == HighlightColor.NONE }?.let(swingUtils::colorForHighLight)
        background = color
        foreground = if (color == null) null else Color.BLACK
    }

    private fun exportSelection() {
        val chooser = JFileChooser().apply { dialogTitle = "Specify a file to save the CSV data" }
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return
        try {
            tableModel.writeCsv(chooser.selectedFile, table.selectedModelRows)
        } catch (e: IOException) {
            JOptionPane.showMessageDialog(this, e.message, "CSV export failed", JOptionPane.ERROR_MESSAGE)
        }
    }
}

internal val JTable.selectedModelRow: Int?
    get() = selectedRow.takeIf { it >= 0 }?.let(::convertRowIndexToModel)

internal val JTable.selectedModelRows: List<Int>
    get() = selectedRows.map(::convertRowIndexToModel)

internal fun JPopupMenu.item(
    label: String,
    action: () -> Unit,
): JMenuItem = add(label).apply { addActionListener { action() } }
