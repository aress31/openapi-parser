package swurg.ui.tables

import com.formdev.flatlaf.FlatClientProperties.OUTLINE_ERROR
import com.formdev.flatlaf.extras.components.FlatTextField
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.util.regex.PatternSyntaxException
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.RowFilter
import javax.swing.table.TableRowSorter

private const val FILTER_HINT = "Case-sensitive regular expression"

internal class FilterPanel(
    private val sorter: TableRowSorter<AnnotatedTableModel>,
) : JPanel(MigLayout("insets 0, fillx, gap 8, novisualpadding")) {
    private val hits = JLabel().styled(Styles.FIELD_SUFFIX)
    private val filter =
        FlatTextField().apply {
            style = Styles.FIELD
            columns = 32
            placeholderText = FILTER_HINT
            leadingIcon = themedIcon(Feather.SEARCH)
            trailingComponent = hits
            isShowClearButton = true
            toolTipText = FILTER_HINT
        }

    init {
        styled(Styles.TOOLBAR)
        add(JLabel("Filter").apply { labelFor = filter })
        add(filter, "growx, pushx")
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
            filter.outline = null
            filter.toolTipText = FILTER_HINT
        } catch (e: PatternSyntaxException) {
            sorter.rowFilter = null
            filter.outline = OUTLINE_ERROR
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
