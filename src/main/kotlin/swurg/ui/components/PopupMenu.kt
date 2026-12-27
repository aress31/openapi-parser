package swurg.ui.components

import com.formdev.flatlaf.extras.components.FlatMenuItem
import org.kordamp.ikonli.Ikon
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.themedIcon
import javax.swing.JMenuItem
import javax.swing.JPopupMenu

internal fun JPopupMenu.item(
    label: String,
    glyph: Ikon? = null,
    onClick: JMenuItem.() -> Unit,
): JMenuItem {
    val item =
        FlatMenuItem().plainText().apply {
            style = Styles.MENU_ITEM
            text = label
            if (glyph != null) {
                icon = themedIcon(glyph)
                disabledIcon = disabledIconFor(glyph)
            }
            addActionListener { onClick() }
        }
    return add(item)
}
