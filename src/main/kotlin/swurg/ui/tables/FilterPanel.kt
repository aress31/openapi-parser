package swurg.ui.tables

import com.formdev.flatlaf.FlatClientProperties.OUTLINE_ERROR
import com.formdev.flatlaf.extras.components.FlatComboBox
import com.formdev.flatlaf.extras.components.FlatTextField
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.util.regex.PatternSyntaxException
import javax.swing.DefaultComboBoxModel
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.RowFilter
import javax.swing.SwingConstants

private const val FILTER_HINT = "Case-sensitive regular expression"
private typealias TableFilter = RowFilter<AnnotatedTableModel, Int>

internal class FilterPanel(
    table: AnnotatedTable<*>,
    private val rowName: String,
    filterColumn: String,
) : JPanel(MigLayout("insets 0, fillx, gap 10, hidemode 3, novisualpadding", "[grow,fill,110:420:520][]", "[fill]")) {
    private val sorter = table.sorter
    private val column = table.getColumn(filterColumn).modelIndex
    private val allValues = "All ${filterColumn.lowercase()}s"
    private val hits = JLabel().styled(Styles.MUTED)
    private val counts =
        JPanel(MigLayout("insets 0, align right center, gap 10, novisualpadding")).apply {
            isOpaque = false
            add(hits)
        }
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
    private val choices =
        FlatComboBox<String>().apply {
            style = Styles.COLUMN_FILTER
            accessibleContext.accessibleName = "Filter by $rowName ${filterColumn.lowercase()}"
            addActionListener { updateFilter() }
        }
    private var restriction: ((Int) -> Boolean)? = null

    init {
        styled(Styles.FILTER_BAR)
        add(filter)
        add(choices)
        add(counts, "dock east, gapleft 12")
        filter.onTextChange { updateFilter() }
        sorter.addRowSorterListener { updateCount() }
        sorter.model.onRowsChanged {
            val previous = choices.selectedItem
            refreshChoices()
            if (choices.selectedItem != previous) updateFilter() else updateCount()
        }
        refreshChoices()
        updateCount()
    }

    fun addCount(label: JLabel) {
        counts.add(JSeparator(SwingConstants.VERTICAL), "h 16!")
        counts.add(label)
    }

    fun restrictTo(matches: ((Int) -> Boolean)?) {
        if (restriction === matches) return
        restriction = matches
        if (matches != null) filter.text = ""
        refreshChoices(keepSelection = matches == null)
        updateFilter()
    }

    private fun matchesRestriction(row: Int) = restriction?.invoke(row) ?: true

    private fun refreshChoices(keepSelection: Boolean = true) {
        val selected = choices.selectedItem
        val values = sortedSetOf<String>()
        for (row in 0 until sorter.model.rowCount) {
            if (matchesRestriction(row)) values += sorter.model.getValueAt(row, column).toString()
        }
        choices.model =
            DefaultComboBoxModel(arrayOf(allValues)).apply {
                addAll(values)
                if (keepSelection && selected is String && selected in values) selectedItem = selected
            }
    }

    private fun selectionFilter(): TableFilter? {
        val selected = choices.selectedItem.takeIf { choices.selectedIndex > 0 }
        if (selected == null && restriction == null) return null
        return object : TableFilter() {
            override fun include(entry: Entry<out AnnotatedTableModel, out Int>) =
                (selected == null || entry.getStringValue(column) == selected) && matchesRestriction(entry.identifier)
        }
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
        val filters = listOfNotNull(selectionFilter(), textFilter)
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
