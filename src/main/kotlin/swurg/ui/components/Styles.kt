package swurg.ui.components

import com.formdev.flatlaf.FlatClientProperties.STYLE
import java.awt.Color
import javax.swing.JComponent
import javax.swing.UIManager
import kotlin.math.roundToInt

// Inherit the active Swing look and feel and style only the extension's own components.
internal object Styles {
    private const val ACCENT = "#f57534"
    const val MUTED = "foreground: mix(\$Label.foreground,\$Panel.background,72%)"
    const val FRAMELESS = "border: 0,0,0,0"
    const val CELL_PADDING = 8
    private const val CARD = "background: \$Table.background; arc: 12"
    private const val CELL_MARGINS = "cellMargins: 0,$CELL_PADDING,0,$CELL_PADDING"
    private const val SELECTION = "selectionInsets: 1,3,1,3; selectionArc: 8"
    private const val LINK_BUTTON = "arc: 8"
    private const val UNDERLINE = "underlineColor: $ACCENT; inactiveUnderlineColor: $ACCENT"

    const val TABS =
        "font: bold +1; textIconGap: 8; " +
            "tabSelectionHeight: 3; tabSelectionArc: 4; tabSelectionInsets: 0,8,0,8; $UNDERLINE"
    const val REQUEST_TABS = "font: bold; tabSelectionHeight: 2; $UNDERLINE"
    const val BRAND = "font: bold +4"
    const val CAPTION = "font: +1; $MUTED"
    const val EMPTY_TITLE = "font: bold +8"
    const val EMPTY_ACTION = "font: bold +1; margin: 7,14,7,14; iconTextGap: 8; arc: 10"

    const val TOOLBAR_INSETS = "border: 10,16,2,16"
    const val TOOLBAR = "$TOOLBAR_INSETS; focusableButtons: true"
    const val TOOLBAR_TITLE = "font: bold +2; iconTextGap: 9"
    const val TOOL_TOGGLE =
        "arc: 8; toolbar.margin: 5,9,5,9; toolbar.selectedBackground: \$Table.selectionBackground; " +
            "toolbar.selectedForeground: \$Table.selectionForeground"
    const val STATUS = "$MUTED; border: 9,16,9,16; iconTextGap: 8"
    const val FILTER_BAR = "border: 6,16,10,16"
    const val METHOD_FILTER = "arc: 10; padding: 4,10,4,6"
    const val ICON_BUTTON = "arc: 6; toolbar.margin: 5,6,5,6; iconTextGap: 7; focusable: true"
    const val FIELD = "arc: 10; margin: 5,8,5,8; iconTextGap: 6"
    const val FIELD_ACTION = "font: bold; toolbar.margin: 2,9,2,9"
    const val BUTTON = "arc: 10; margin: 5,12,5,12"
    const val ERROR = "foreground: \$Component.error.focusedBorderColor; border: 5,8,5,8"
    const val FIELD_ERROR = "font: bold; border: 0,4,0,6"

    const val TABLE = "rowHeight: 30; $CELL_MARGINS; showHorizontalLines: false; showVerticalLines: false; $SELECTION"
    const val HEADER = "height: 30; $CELL_MARGINS; font: bold"
    const val SCROLL = "arc: 10"
    const val SPLIT = "dividerSize: 8; style: grip; gripDotCount: 4; gripDotSize: 2; gripGap: 3"
    const val POPUP = "borderInsets: 5,1,5,1"
    const val MENU_ITEM = "margin: 4,9,4,9; selectionInsets: 0,3,0,3; selectionArc: 6"

    const val DESCRIPTION = "$CAPTION; $FRAMELESS"
    const val VERSION = "border: 3,7,3,7,\$Component.borderColor,1,8"
    const val RESOURCES = "$CARD; border: 1,1,1,1,\$Component.borderColor,1,12"
    const val DEVELOPER = "$CARD; border: 18,20,18,14,\$Component.borderColor,1,12"
    const val LINK = "$LINK_BUTTON; iconTextGap: 6"
    const val RESOURCE_LINK =
        "$LINK_BUTTON; iconTextGap: 14; font: bold +1; toolbar.margin: 16,18,16,18; toolbar.spacingInsets: 0,0,0,0"

    val accent: Color = Color.decode(ACCENT)
}

internal fun <T : JComponent> T.styled(style: String): T = apply { putClientProperty(STYLE, style) }

// Read the host's scale for custom painting. Initialising our own UIScale would install global listeners.
internal fun scaled(size: Int): Int = (size * (UIManager.get("laf.scaleFactor") as? Float ?: 1f)).roundToInt()
