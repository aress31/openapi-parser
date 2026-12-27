package swurg.ui.tables

import swurg.ui.components.plainText
import javax.swing.table.DefaultTableCellRenderer

internal const val MISSING_VALUE = "\u2014"

internal class TextCellRenderer(
    private val missingTooltip: String? = null,
) : DefaultTableCellRenderer() {
    init {
        plainText()
    }

    override fun setValue(value: Any?) {
        // A parameter can contain an empty string. Only null means the value is absent.
        super.setValue(value ?: MISSING_VALUE)
        toolTipText = if (value == null) missingTooltip else null
    }
}
