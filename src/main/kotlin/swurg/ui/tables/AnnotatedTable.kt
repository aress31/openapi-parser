package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.swing.SwingUtils
import swurg.ui.components.Styles
import swurg.ui.components.styled
import java.awt.Color
import java.awt.Component
import java.awt.Point
import java.awt.event.MouseEvent
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.table.TableCellRenderer
import javax.swing.table.TableRowSorter

internal class AnnotatedTable<M : AnnotatedTableModel>(
    val tableModel: M,
    private val swingUtils: SwingUtils,
) : JTable(tableModel) {
    val sorter = TableRowSorter<AnnotatedTableModel>(tableModel).apply { sortsOnUpdates = true }

    val selectedModelRow: Int?
        get() = selectedRow.takeIf { it >= 0 }?.let(::convertRowIndexToModel)

    val selectedModelRows: List<Int>
        get() = selectedRows.map(::convertRowIndexToModel)

    init {
        styled(Styles.TABLE)
        tableHeader.styled(Styles.HEADER)
        rowSorter = sorter
        getColumn("#").maxWidth = getFontMetrics(font).stringWidth("000000") + 16
        putClientProperty("terminateEditOnFocusLost", true)
        // Descriptions and parameter values can contain literal HTML.
        val textRenderer = DefaultTableCellRenderer().apply { putClientProperty("html.disable", true) }
        setDefaultRenderer(String::class.java, textRenderer)
    }

    override fun prepareRenderer(
        renderer: TableCellRenderer,
        row: Int,
        column: Int,
    ): Component {
        // Set unselected colours before Swing paints selection and focus.
        if (renderer is DefaultTableCellRenderer) {
            val color = highlightColor(tableModel.highlightAt(convertRowIndexToModel(row)))
            renderer.background = color
            renderer.foreground = if (color == null) null else Color.BLACK
        }
        return super.prepareRenderer(renderer, row, column)
    }

    override fun getPopupLocation(event: MouseEvent?): Point? {
        // Preserve multi-selection when the pointer is already over a selected row.
        if (event != null) {
            val row = rowAtPoint(event.point)
            if (row >= 0 && !isRowSelected(row)) setRowSelectionInterval(row, row)
        }
        return super.getPopupLocation(event)
    }

    fun highlightColor(highlight: HighlightColor?): Color? =
        highlight?.takeUnless { it == HighlightColor.NONE }?.let(swingUtils::colorForHighLight)

    fun highlightSelection(color: HighlightColor) {
        selectedModelRows.forEach { tableModel.setHighlight(it, color) }
        repaint()
    }
}
