package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.util.ColorFunctions
import swurg.ui.components.Styles
import swurg.ui.components.scaled
import swurg.ui.components.styled
import java.awt.Color
import java.awt.Component
import java.awt.Point
import java.awt.event.MouseEvent
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.table.TableCellRenderer
import javax.swing.table.TableRowSorter

// Relative luminance at which black and white text have equal contrast.
private const val CONTRAST_CROSSOVER = 0.17913f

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
        updateIndexWidth()
        addPropertyChangeListener("font") { updateIndexWidth() }
        putClientProperty("terminateEditOnFocusLost", true)
        setDefaultRenderer(String::class.java, plainTextRenderer())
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
            renderer.foreground = color?.contrastingText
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

    private fun updateIndexWidth() {
        val metrics = getFontMetrics(font ?: return)
        getColumn("#").maxWidth = metrics.stringWidth("000000") + scaled(2 * Styles.CELL_PADDING)
    }
}

// Descriptions and parameter values can contain literal HTML.
internal fun plainTextRenderer() = DefaultTableCellRenderer().apply { putClientProperty("html.disable", true) }

private val Color.contrastingText: Color
    get() = if (ColorFunctions.luma(this) < CONTRAST_CROSSOVER) Color.WHITE else Color.BLACK
