package swurg.ui.components

import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.swing.FontIcon
import javax.swing.Icon
import javax.swing.JComponent

internal fun JComponent.themedIcon(glyph: Ikon): Icon =
    FontIcon.of(glyph, 16, foreground).also { icon ->
        addPropertyChangeListener("foreground") { icon.iconColor = foreground }
    }
