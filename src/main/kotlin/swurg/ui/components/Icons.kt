package swurg.ui.components

import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.swing.FontIcon
import java.awt.Color
import javax.swing.JComponent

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
