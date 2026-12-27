package swurg.ui.tables

import com.formdev.flatlaf.FlatClientProperties.OUTLINE_ERROR
import com.formdev.flatlaf.extras.components.FlatComboBox
import com.formdev.flatlaf.extras.components.FlatTextField
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.scaled
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.awt.BorderLayout
import java.util.regex.PatternSyntaxException
import javax.swing.DefaultComboBoxModel
import javax.swing.JButton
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
    filterColumns: Array<out String>,
) : JPanel(BorderLayout(scaled(12), 0)) {
    private val sorter = table.sorter
    private val controls =
        JPanel(MigLayout("insets 0, fillx, gapx 10!, hidemode 3, novisualpadding", "[grow,fill,110:420:520][pref!]", "[fill]")).apply {
            isOpaque = false
        }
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
        filterColumns.associate { name ->
            table.getColumn(name).modelIndex to
                FlatComboBox<String>().apply {
                    style = Styles.COLUMN_FILTER
                    accessibleContext.accessibleName = "Filter by ${name.lowercase()}"
                    addActionListener { updateFilter() }
                }
        }
    private var restriction: ((Int) -> Boolean)? = null

    init {
        styled(Styles.FILTER_BAR)
        controls.add(filter)
        choices.values.forEach { controls.add(it) }
        add(controls, BorderLayout.CENTER)
        add(counts, BorderLayout.LINE_END)
        filter.onTextChange { updateFilter() }
        sorter.addRowSorterListener { updateCount() }
        sorter.model.onRowsChanged {
            val previous = selections()
            refreshChoices()
            if (selections() != previous) updateFilter() else updateCount()
        }
        refreshChoices()
        updateCount()
    }

    fun addChip(button: JButton) {
        controls.add(button, "wmax 310")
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
        for ((column, combo) in choices) {
            val selected = combo.selectedItem
            val values = sortedSetOf<String>()
            for (row in 0 until sorter.model.rowCount) {
                if (matchesRestriction(row)) values += sorter.model.filterValuesAt(row, column)
            }
            val allValues = "All ${sorter.model.getColumnName(column).lowercase()}s"
            combo.model =
                DefaultComboBoxModel(arrayOf(allValues)).apply {
                    addAll(values)
                    if (keepSelection && selected is String && selected in values) selectedItem = selected
                }
        }
    }

    private fun selections() =
        choices.filterValues { it.selectedIndex > 0 }.mapValues { (_, combo) -> combo.getItemAt(combo.selectedIndex) }

    private fun selectionFilter(): TableFilter? {
        val selected = selections()
        if (selected.isEmpty() && restriction == null) return null
        return object : TableFilter() {
            override fun include(entry: Entry<out AnnotatedTableModel, out Int>) =
                matchesRestriction(entry.identifier) &&
                    selected.all { (column, value) -> value in entry.model.filterValuesAt(entry.identifier, column) }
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
