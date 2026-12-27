package swurg.ui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.logging.Logging
import org.kordamp.ikonli.Ikon
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.runAction
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JPopupMenu

internal fun JPopupMenu.withTableActions(
    table: AnnotatedTable<*>,
    logging: Logging,
) = styled(Styles.POPUP).apply {
    if (componentCount > 0) addSeparator()
    add(table.highlightMenu())
    item("Export to CSV", Feather.DOWNLOAD) {
        table.runAction(logging, "CSV export failed", "Choose a writable folder and make sure the file is not in use.") {
            table.exportCsv()
        }
    }
}

internal fun JPopupMenu.item(
    label: String,
    glyph: Ikon,
    onClick: JMenuItem.() -> Unit,
): JMenuItem =
    add(label).styled(Styles.MENU_ITEM).apply {
        icon = themedIcon(glyph)
        disabledIcon = disabledIconFor(glyph)
        addActionListener { onClick() }
    }

private fun AnnotatedTable<*>.highlightMenu() =
    JMenu("Highlight").styled(Styles.MENU_ITEM).apply {
        icon = themedIcon(Feather.DROPLET)
        popupMenu.styled(Styles.POPUP)
        for (highlight in HighlightColor.entries) {
            add(highlight.displayName()).styled(Styles.MENU_ITEM).apply {
                icon =
                    if (highlight == HighlightColor.NONE) {
                        themedIcon(Feather.SLASH)
                    } else {
                        themedIcon(Feather.CIRCLE) { highlightColor(highlight) ?: foreground }
                    }
                addActionListener { highlightSelection(highlight) }
            }
        }
    }
