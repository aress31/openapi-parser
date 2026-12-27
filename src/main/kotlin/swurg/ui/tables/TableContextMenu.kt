package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.feather.Feather
import org.kordamp.ikonli.swing.FontIcon
import swurg.ui.components.ICON_SIZE
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JPopupMenu

internal fun JPopupMenu.withTableActions(table: AnnotatedTable<*>) =
    styled(Styles.POPUP).apply {
        if (componentCount > 0) addSeparator()
        add(table.highlightMenu())
        item("Export to CSV", Feather.DOWNLOAD) { table.exportCsv() }
    }

internal fun JPopupMenu.item(
    label: String,
    glyph: Ikon,
    onClick: JMenuItem.() -> Unit,
): JMenuItem =
    add(label).styled(Styles.MENU_ITEM).apply {
        icon = themedIcon(glyph)
        addActionListener { onClick() }
    }

private fun AnnotatedTable<*>.highlightMenu() =
    JMenu("Highlight").styled(Styles.MENU_ITEM).apply {
        icon = themedIcon(Feather.DROPLET)
        popupMenu.styled(Styles.POPUP)
        for (highlight in HighlightColor.entries) {
            add(highlight.displayName()).styled(Styles.MENU_ITEM).apply {
                icon = highlightColor(highlight)?.let { FontIcon.of(Feather.CIRCLE, ICON_SIZE, it) } ?: themedIcon(Feather.SLASH)
                addActionListener { highlightSelection(highlight) }
            }
        }
    }
