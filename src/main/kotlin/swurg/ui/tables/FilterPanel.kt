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
private typealias TableFilter = RowFilter<AnnotatedTableModel, Int>

internal class FilterPanel(
    private val sorter: TableRowSorter<AnnotatedTableModel>,
    private val rowName: String,
) : JPanel(MigLayout("insets 0, fillx, gap 10, hidemode 3, novisualpadding", "[grow,fill,110:420:520][]", "[fill]")) {
    private val hits = JLabel().styled(Styles.MUTED)
    private val invalidRegex = JLabel("Invalid regex").styled(Styles.FIELD_ERROR)
    private val filter =
        FlatTextField().apply {
            style = Styles.FIELD
            placeholderText = "Filter ${rowName}s by regex"
            accessibleContext.accessibleName = "Filter ${rowName}s"
            leadingIcon = themedIcon(Feather.SEARCH)
            isShowClearButton = true
            toolTipText = FILTER_HINT
        }
    private var restriction: TableFilter? = null

    init {
        styled(Styles.FILTER_BAR)
        add(filter)
        add(hits, "dock east, gapleft 12")
        filter.onTextChange { updateFilter() }
        sorter.addRowSorterListener { updateCount() }
        sorter.model.onRowsChanged { updateCount() }
    }

    fun restrictTo(matches: ((Int) -> Boolean)?) {
        restriction =
            matches?.let {
                object : TableFilter() {
                    override fun include(entry: Entry<out AnnotatedTableModel, out Int>) = it(entry.identifier)
                }
            }
        updateFilter()
    }

    fun clearText() {
        filter.text = ""
    }

    private fun updateFilter() {
        val regex = filter.text
        val textFilter: TableFilter? =
            try {
                filter.outline = null
                filter.trailingComponent = null
                filter.toolTipText = FILTER_HINT
                if (regex.isBlank()) null else RowFilter.regexFilter(regex)
            } catch (e: PatternSyntaxException) {
                filter.outline = OUTLINE_ERROR
                filter.trailingComponent = invalidRegex
                filter.toolTipText = e.description
                null
            }
        val filters = listOfNotNull(textFilter, restriction)
        sorter.rowFilter =
            when (filters.size) {
                0 -> null
                1 -> filters.single()
                else -> RowFilter.andFilter(filters)
            }
        updateCount()
    }

    private fun updateCount() {
        val total = sorter.model.rowCount
        val label = if (total == 1) rowName else "${rowName}s"
        hits.text = if (sorter.rowFilter == null) "$total $label" else "${sorter.viewRowCount} of $total $label"
    }
}
