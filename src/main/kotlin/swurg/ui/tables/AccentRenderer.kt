package swurg.ui.tables

import com.formdev.flatlaf.FlatIconColors
import com.formdev.flatlaf.util.ColorFunctions
import swurg.ui.components.plainText
import java.awt.Component
import java.awt.Font
import javax.swing.JTable
import javax.swing.UIManager
import javax.swing.table.DefaultTableCellRenderer

internal open class AccentRenderer(
    private val colorFor: (String) -> FlatIconColors?,
) : DefaultTableCellRenderer() {
    init {
        plainText()
    }

    override fun getTableCellRendererComponent(
        table: JTable,
        value: Any?,
        isSelected: Boolean,
        hasFocus: Boolean,
        row: Int,
        column: Int,
    ): Component {
        val highlighted = isForegroundSet
        super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
        if (value !is String || value.isEmpty()) return this
        val color = colorFor(value) ?: return this
        font = table.font.deriveFont(Font.BOLD)
        if (isSelected || highlighted || hasFocus) return this
        val tint = UIManager.getColor(color.key) ?: return this
        foreground = ColorFunctions.mix(tint, table.foreground, 0.55f)
        background = ColorFunctions.mix(tint, background, 0.10f)
        return this
    }
}
