package swurg.ui.components

import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.swing.FontIcon
import javax.swing.Icon
import javax.swing.JComponent

internal const val ICON_SIZE = 16

internal fun JComponent.themedIcon(glyph: Ikon): Icon =
    FontIcon.of(glyph, ICON_SIZE, foreground).also { icon ->
        addPropertyChangeListener("foreground") { icon.iconColor = foreground }
    }
