package swurg.ui.components

import com.formdev.flatlaf.extras.components.FlatButton
import com.formdev.flatlaf.extras.components.FlatButton.ButtonType
import com.formdev.flatlaf.extras.components.FlatToolBar
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.theme.Styles
import swurg.ui.theme.Styles.CONTROL_GAP
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JSeparator
import javax.swing.SwingConstants

internal open class Toolbar(
    title: String,
    glyph: Feather,
) : FlatToolBar() {
    private val heading =
        JLabel(title).styled(Styles.TOOLBAR_TITLE).apply {
            putClientProperty("html.disable", true)
            icon = themedIcon(glyph) { Styles.accent }
        }

    init {
        name = title
        isFloatable = false
        layout = MigLayout("insets 0, fillx, gap 0, hidemode 3, novisualpadding", "", "[30::,center]")
        style = Styles.TOOLBAR
        add(heading, "gapright $CONTROL_GAP, wmin 0")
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
        add(first, "pushx, align right, gapleft $CONTROL_GAP")
        for (action in others) {
            add(JSeparator(SwingConstants.VERTICAL), "h 16!, gapx $CONTROL_GAP! $CONTROL_GAP!")
            add(action)
        }
    }
}

internal fun toolbarButton(
    glyph: Feather,
    description: String,
    label: String? = null,
    action: () -> Unit,
) = FlatButton().apply {
    buttonType = ButtonType.toolBarButton
    style = Styles.TOOLBAR_BUTTON
    icon = themedIcon(glyph)
    disabledIcon = disabledIconFor(glyph)
    text = label
    toolTipText = description
    accessibleContext.accessibleName = description
    addActionListener { action() }
}
