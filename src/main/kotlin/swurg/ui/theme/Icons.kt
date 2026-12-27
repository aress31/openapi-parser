package swurg.ui.theme

import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.swing.FontIcon
import java.awt.Color
import javax.swing.JComponent
import javax.swing.JMenuItem
import javax.swing.JTabbedPane
import javax.swing.UIManager

private const val ICON_SIZE = 16

internal fun JComponent.themedIcon(
    glyph: Ikon,
    color: () -> Color? = { foreground },
): FontIcon {
    val icon = FontIcon.of(glyph, scaled(ICON_SIZE))

    // Swing can clear the foreground while replacing the UI delegate.
    fun updateColor() = color()?.let(icon::setIconColor)

    updateColor()
    addPropertyChangeListener("foreground") { updateColor() }
    addPropertyChangeListener("UI") {
        icon.iconSize = scaled(ICON_SIZE)
        updateColor()
    }
    return icon
}

// Swing cannot derive a disabled image from an Ikonli font glyph.
internal fun JComponent.disabledIconFor(glyph: Ikon): FontIcon {
    val key =
        when (this) {
            is JMenuItem -> "MenuItem.disabledForeground"
            is JTabbedPane -> "TabbedPane.disabledForeground"
            else -> "Button.disabledText"
        }
    return themedIcon(glyph) { UIManager.getColor(key) ?: UIManager.getColor("Label.disabledForeground") }
}
