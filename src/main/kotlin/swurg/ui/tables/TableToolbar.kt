package swurg.ui.tables

import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JSeparator
import javax.swing.JToolBar
import javax.swing.SwingConstants

internal open class TableToolbar(
    name: String,
    glyph: Feather,
) : JToolBar(name) {
    private val heading =
        JLabel(name).styled(Styles.TOOLBAR_TITLE).apply {
            putClientProperty("html.disable", true)
            icon = themedIcon(glyph) { Styles.accent }
        }

    init {
        isFloatable = false
        layout = MigLayout("insets 0, fillx, gap 4, hidemode 3, novisualpadding", "", "[30::,center]")
        styled(Styles.TOOLBAR)
        add(heading, "gapright 6, wmin 0")
    }

    fun setHeading(
        title: String,
        tooltip: String,
    ) {
        heading.text = title
        heading.toolTipText = tooltip
    }

    fun addActions(
        first: JButton,
        vararg others: JButton,
    ) {
        add(first, "pushx, align right, gapleft 12")
        for (action in others) {
            add(JSeparator(SwingConstants.VERTICAL), "h 16!, gapx 8 4")
            add(action)
        }
    }
}
