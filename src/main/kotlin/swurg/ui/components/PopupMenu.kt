package swurg.ui.components

import com.formdev.flatlaf.extras.components.FlatMenuItem
import com.formdev.flatlaf.util.SystemInfo
import org.kordamp.ikonli.Ikon
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.themedIcon
import java.awt.event.InputEvent
import javax.swing.JMenuItem
import javax.swing.JPopupMenu
import javax.swing.KeyStroke

internal fun menuShortcut(keyCode: Int): KeyStroke {
    val modifier = if (SystemInfo.isMacOS) InputEvent.META_DOWN_MASK else InputEvent.CTRL_DOWN_MASK
    return KeyStroke.getKeyStroke(keyCode, modifier)
}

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
