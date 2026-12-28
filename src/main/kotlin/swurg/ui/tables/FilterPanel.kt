package swurg.ui.tables

import com.formdev.flatlaf.FlatClientProperties.OUTLINE_ERROR
import com.formdev.flatlaf.extras.components.FlatComboBox
import com.formdev.flatlaf.extras.components.FlatTextField
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.onTextChange
import swurg.ui.theme.Styles
import swurg.ui.theme.Styles.CONTROL_GAP
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.awt.event.ItemEvent
import java.util.regex.PatternSyntaxException
import javax.swing.DefaultComboBoxModel
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.RowFilter
import javax.swing.SwingConstants
import javax.swing.table.TableRowSorter

private const val FILTER_HINT = "Case-sensitive regular expression"
private const val FILTER_CONTROL = "cell 1 0, gapleft $CONTROL_GAP!"
private const val COUNTS = "cell 2 0"
private typealias TableFilter = RowFilter<AnnotatedTableModel, Int>

internal class FilterPanel(
    table: AnnotatedTable<*>,
    private val rowName: String,
    filterColumns: Array<out String>,
) : JPanel(
        MigLayout(
            "insets 0, fillx, gapx 0, hidemode 3, novisualpadding",
            "[fill,110:520:520][]$CONTROL_GAP![grow,right]",
            "[fill]",
        ),
    ) {
    private val sorter = TableRowSorter<AnnotatedTableModel>(table.tableModel).apply { sortsOnUpdates = true }
    private val isFiltered get() = sorter.rowFilter != null
    private val hits = JLabel().styled(Styles.MUTED)
    private val invalidRegex = JLabel("Invalid regex").styled(Styles.FIELD_ERROR).apply { isVisible = false }
    private val filter =
        FlatTextField().apply {
            style = Styles.FIELD
            placeholderText = "Filter ${rowName}s by regex"
            accessibleContext.accessibleName = "Filter ${rowName}s"
            leadingIcon = themedIcon(Feather.SEARCH)
            trailingComponent = invalidRegex
            isShowClearButton = true
            toolTipText = FILTER_HINT
        }
    private val choices =
        filterColumns.associate { name ->
            table.getColumn(name).modelIndex to
                FlatComboBox<String>().apply {
                    style = Styles.COLUMN_FILTER
                    accessibleContext.accessibleName = "Filter by ${name.lowercase()}"
                    addItemListener { if (it.stateChange == ItemEvent.SELECTED) updateFilter() }
                }
        }
    private var restriction: ((Int) -> Boolean)? = null

    init {
        table.rowSorter = sorter
        styled(Styles.FILTER_BAR)
        add(filter)
        choices.values.forEach { add(it, FILTER_CONTROL) }
        add(hits, COUNTS)
        filter.onTextChange(::updateFilter)
        sorter.addRowSorterListener { updateCount() }
        sorter.model.onRowsChanged { refreshFilters() }
        refreshFilters()
    }

    fun addChip(button: JButton) {
        add(button, "$FILTER_CONTROL, wmax 310")
    }

    fun setFilterVisible(
        column: Int,
        visible: Boolean,
    ) {
        val combo = choices.getValue(column)
        if (!visible && combo.selectedIndex > 0) combo.selectedIndex = 0
        combo.isVisible = visible
    }

    fun addCount(
        label: JLabel,
        onChange: (filtered: Boolean) -> Unit,
    ) {
        add(JSeparator(SwingConstants.VERTICAL), "$COUNTS, h 16!, gapx $CONTROL_GAP! $CONTROL_GAP!")
        add(label, COUNTS)

        fun refresh() = onChange(isFiltered)
        sorter.model.addTableModelListener { refresh() }
        sorter.addRowSorterListener { refresh() }
        refresh()
    }

    fun restrictTo(matches: ((Int) -> Boolean)?) {
        if (restriction === matches) return
        restriction = matches
        refreshFilters(restrictionChanged = true)
    }

    private fun matchesRestriction(row: Int) = restriction?.invoke(row) ?: true

    private fun refreshFilters(restrictionChanged: Boolean = false) {
        val reset = sorter.model.rowCount == 0 || (restrictionChanged && restriction != null)
        var refilter = restrictionChanged
        for ((column, combo) in choices) {
            val selected = combo.selectedItem
            val values = sortedSetOf<String>()
            for (row in 0..<sorter.model.rowCount) {
                if (matchesRestriction(row)) values += sorter.model.filterValuesAt(row, column)
            }
            val allValues = "All ${sorter.model.getColumnName(column).lowercase()}s"
            combo.model =
                DefaultComboBoxModel(arrayOf(allValues)).apply {
                    addAll(values)
                    if (!reset && selected is String && selected in values) selectedItem = selected
                }
            if (selected != combo.selectedItem) refilter = true
        }

        // Clearing the text already triggers the document listener with the new choices.
        when {
            reset && filter.text.isNotEmpty() -> filter.text = ""
            refilter -> updateFilter()
            else -> updateCount()
        }
    }

    private fun selections() =
        buildMap {
            for ((column, combo) in choices) {
                val index = combo.selectedIndex
                if (index > 0) put(column, combo.getItemAt(index))
            }
        }

    private fun selectionFilter(): TableFilter? {
        val selected = selections()
        if (selected.isEmpty() && restriction == null) return null
        return object : TableFilter() {
            override fun include(entry: Entry<out AnnotatedTableModel, out Int>) =
                matchesRestriction(entry.identifier) &&
                    selected.all { (column, value) -> value in entry.model.filterValuesAt(entry.identifier, column) }
        }
    }

    private fun updateFilter(regex: String = filter.text) {
        var error: String? = null
        val textFilter: TableFilter? =
            try {
                if (regex.isBlank()) null else RowFilter.regexFilter(regex)
            } catch (e: PatternSyntaxException) {
                error = e.description
                null
            }
        filter.outline = if (error == null) null else OUTLINE_ERROR
        filter.toolTipText = error ?: FILTER_HINT
        invalidRegex.isVisible = error != null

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
        hits.text = if (isFiltered) "${sorter.viewRowCount} of $total $label" else "$total $label"
    }
}
