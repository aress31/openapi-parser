package swurg.gui.tables

import swurg.gui.components.onTextChange
import java.awt.BorderLayout
import java.util.regex.PatternSyntaxException
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JTextField
import javax.swing.RowFilter
import javax.swing.border.EmptyBorder
import javax.swing.table.TableRowSorter

internal class FilterPanel(
    private val sorter: TableRowSorter<AnnotatedTableModel>,
) : JPanel(BorderLayout(6, 0)) {
    private val filter = JTextField(32)
    private val hits = JLabel()

    init {
        border = EmptyBorder(5, 5, 5, 5)
        add(JLabel("Filter (regex, case-sensitive):").apply { labelFor = filter }, BorderLayout.WEST)
        add(filter)
        add(hits, BorderLayout.EAST)
        filter.onTextChange(::updateFilter)
        sorter.addRowSorterListener { updateCount() }
    }

    private fun updateFilter() {
        try {
            val regex = filter.text
            if (regex.isBlank()) {
                sorter.rowFilter = null
                hits.text = ""
            } else {
                sorter.rowFilter = RowFilter.regexFilter(regex)
            }
            filter.toolTipText = null
        } catch (e: PatternSyntaxException) {
            sorter.rowFilter = null
            filter.toolTipText = e.description
            hits.text = "Invalid regex"
        }
    }

    private fun updateCount() {
        if (sorter.rowFilter == null) return
        val count = sorter.viewRowCount
        hits.text = if (count == 1) "1 hit" else "$count hits"
    }
}
