package swurg.ui.tables

import com.formdev.flatlaf.FlatClientProperties.OUTLINE
import com.formdev.flatlaf.FlatClientProperties.OUTLINE_ERROR
import com.formdev.flatlaf.FlatClientProperties.PLACEHOLDER_TEXT
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_LEADING_ICON
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_TRAILING_COMPONENT
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.awt.BorderLayout
import java.util.regex.PatternSyntaxException
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JTextField
import javax.swing.RowFilter
import javax.swing.table.TableRowSorter

private const val FILTER_HINT = "Case-sensitive regular expression"

internal class FilterPanel(
    private val sorter: TableRowSorter<AnnotatedTableModel>,
) : JPanel(BorderLayout(8, 0)) {
    private val hits = JLabel().styled(Styles.FIELD_SUFFIX)
    private val filter =
        JTextField(32).styled(Styles.FIELD).apply {
            putClientProperty(PLACEHOLDER_TEXT, FILTER_HINT)
            putClientProperty(TEXT_FIELD_LEADING_ICON, themedIcon(Feather.SEARCH))
            putClientProperty(TEXT_FIELD_TRAILING_COMPONENT, hits)
            toolTipText = FILTER_HINT
        }

    init {
        styled(Styles.TOOLBAR)
        add(JLabel("Filter").apply { labelFor = filter }, BorderLayout.WEST)
        add(filter)
        filter.onTextChange(::updateFilter)
        sorter.addRowSorterListener { updateCount() }
    }

    private fun updateFilter(regex: String) {
        try {
            if (regex.isBlank()) {
                sorter.rowFilter = null
                hits.text = ""
            } else {
                sorter.rowFilter = RowFilter.regexFilter(regex)
            }
            filter.putClientProperty(OUTLINE, null)
            filter.toolTipText = FILTER_HINT
        } catch (e: PatternSyntaxException) {
            sorter.rowFilter = null
            filter.putClientProperty(OUTLINE, OUTLINE_ERROR)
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
