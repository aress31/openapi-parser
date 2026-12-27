package swurg.gui.tables

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.editor.HttpRequestEditor
import burp.api.montoya.ui.swing.SwingUtils
import org.apache.commons.csv.CSVFormat
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Point
import java.awt.event.MouseEvent
import java.io.File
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

internal class TablePanel private constructor(
    private val tableModel: AnnotatedTableModel,
    private val swingUtils: SwingUtils,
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
        table.getColumn("#").maxWidth = table.getFontMetrics(table.font).stringWidth("000000") + 10
        table.putClientProperty("terminateEditOnFocusLost", true)
        // Treat descriptions and parameter values as plain text, even when they contain HTML.
        val textRenderer = DefaultTableCellRenderer().apply { putClientProperty("html.disable", true) }
        table.setDefaultRenderer(String::class.java, textRenderer)

        val sorter = TableRowSorter(tableModel).apply { sortsOnUpdates = true }
        table.rowSorter = sorter
        add(FilterPanel(sorter), BorderLayout.NORTH)
        add(JScrollPane(table))
    }

    private fun installContextMenu(menu: JPopupMenu) {
        if (menu.componentCount > 0) menu.addSeparator()
        menu.add(highlightMenu())
        menu.item("Export to CSV") {
            try {
                exportTableToCsv()
            } catch (e: IOException) {
                JOptionPane.showMessageDialog(this, e.message, "CSV export failed", JOptionPane.ERROR_MESSAGE)
            }
        }
        table.componentPopupMenu = menu
    }

    private fun highlightMenu() =
        JMenu("Highlight").apply {
            for (color in HighlightColor.entries) {
                val item = JMenuItem(color.displayName())
                item.isOpaque = true
                if (color != HighlightColor.NONE) item.highlight(color)
                item.addActionListener {
                    table.selectedModelRows().forEach { tableModel.setHighlight(it, color) }
                    table.repaint()
                }
                add(item)
            }
        }

    private fun JComponent.highlight(highlight: HighlightColor?) {
        val color = highlight?.takeUnless { it == HighlightColor.NONE }?.let(swingUtils::colorForHighLight)
        background = color
        foreground = if (color == null) null else Color.BLACK
    }

    private fun exportTableToCsv() {
        val chooser = JFileChooser().apply { dialogTitle = "Specify a file to save the CSV data" }
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return
        val file = chooser.selectedFile
        val output = if (file.name.endsWith(".csv", ignoreCase = true)) file else File(file.parentFile, "${file.name}.csv")

        output.bufferedWriter().use { writer ->
            CSVFormat.DEFAULT.print(writer).use { csv ->
                csv.printRecord(tableModel.columnDescriptions)
                for (row in table.selectedModelRows()) {
                    csv.printRecord(tableModel.columnDescriptions.indices.map { column -> tableModel.getValueAt(row, column) })
                }
            }
        }
    }

    companion object {
        fun forParser(
            model: ParserTableModel,
            api: MontoyaApi,
            viewer: HttpRequestEditor,
            clearLog: () -> Unit,
        ) = TablePanel(model, api.userInterface().swingUtils()).apply {
            table.selectionModel.addListSelectionListener { event ->
                if (!event.valueIsAdjusting) {
                    val row = table.selectedRow
                    viewer.setRequest(if (row < 0) null else model.requestAt(table.convertRowIndexToModel(row)))
                }
            }
            installContextMenu(ParserContextMenu(api, table, model, clearLog))
        }

        fun forParameters(
            model: ParametersTableModel,
            swingUtils: SwingUtils,
        ) = TablePanel(model, swingUtils).apply { installContextMenu(JPopupMenu()) }
    }
}

internal fun JTable.selectedModelRows(): List<Int> = selectedRows.map(::convertRowIndexToModel)

internal fun JPopupMenu.item(
    label: String,
    action: () -> Unit,
): JMenuItem = add(JMenuItem(label).apply { addActionListener { action() } })
