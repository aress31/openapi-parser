package swurg.ui.components

import com.formdev.flatlaf.extras.components.FlatButton
import com.formdev.flatlaf.extras.components.FlatButton.ButtonType
import org.kordamp.ikonli.feather.Feather
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.themedIcon

internal fun toolbarButton(
    glyph: Feather,
    description: String,
    label: String? = null,
    action: () -> Unit,
) = FlatButton().apply {
    buttonType = ButtonType.toolBarButton
    style = Styles.ICON_BUTTON
    icon = themedIcon(glyph)
    disabledIcon = disabledIconFor(glyph)
    text = label
    toolTipText = description
    accessibleContext.accessibleName = description
    addActionListener { action() }
}
