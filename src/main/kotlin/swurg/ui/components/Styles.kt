package swurg.ui.components

import com.formdev.flatlaf.FlatClientProperties.STYLE
import javax.swing.JComponent

// Inherit the active Swing look and feel and style only the extension's own components.
internal object Styles {
    const val ACCENT = "#f57534"
    const val MUTED = "foreground: mix(\$Label.foreground,\$Panel.background,72%)"
    const val FRAMELESS = "border: 0,0,0,0"
    private const val CARD = "background: \$Table.background; arc: 12"
    private const val CELL_MARGINS = "cellMargins: 0,8,0,8"
    private const val SELECTION = "selectionInsets: 1,3,1,3; selectionArc: 8"
    private const val LINK_BUTTON = "buttonType: toolBarButton; arc: 8"
    private const val UNDERLINE = "underlineColor: $ACCENT; inactiveUnderlineColor: $ACCENT"

    const val TABS =
        "font: bold +1; tabHeight: 48; tabInsets: 0,16,0,16; textIconGap: 8; " +
            "tabSelectionHeight: 3; tabSelectionArc: 4; tabSelectionInsets: 0,8,0,8; $UNDERLINE"
    const val REQUEST_TABS = "font: bold; tabHeight: 32; tabSelectionHeight: 2; $UNDERLINE"
    const val BRAND_BAR = "border: 0,18,0,12"
    const val BRAND = "font: bold +4; border: 0,10,0,18"
    const val TITLE = "font: \$h1.font"
    const val SECTION = "font: \$h3.font"
    const val CAPTION = "font: +1; $MUTED"
    const val EMPTY_TITLE = "font: bold +8"
    const val EMPTY_MESSAGE = "font: \$large.font; $MUTED"
    const val SAMPLE = "font: bold +1; margin: 7,14,7,14; iconTextGap: 8; arc: 10"

    const val TOOLBAR = "border: 8,10,8,10"
    const val FIELD = "arc: 10; margin: 5,8,5,8; showClearButton: true; iconTextGap: 6"
    const val FIELD_SUFFIX = "$MUTED; border: 0,4,0,7"
    const val BUTTON = "arc: 10; margin: 5,12,5,12"
    const val LOAD = "$BUTTON; font: bold"
    const val ERROR = "foreground: \$Component.error.focusedBorderColor; border: 5,8,5,8"
    const val SCOPE_BAR = "border: 12,2,12,2"
    const val SCOPE = "font: bold; border: 0,0,0,6"
    const val CHECKBOX = "icon.arc: 6; iconTextGap: 6"
    const val HELP = "background: \$Table.background; border: 6,14,12,14"

    const val TABLE = "$CELL_MARGINS; showHorizontalLines: false; showVerticalLines: false; $SELECTION"
    const val HEADER = "height: 30; $CELL_MARGINS; font: bold"
    const val SCROLL = "arc: 10"
    const val SPLIT = "dividerSize: 8; style: grip; gripDotCount: 4; gripDotSize: 2; gripGap: 3"
    const val POPUP = "borderInsets: 5,1,5,1"
    const val MENU_ITEM = "margin: 4,9,4,9; selectionInsets: 0,3,0,3; selectionArc: 6"

    const val ABOUT = "border: 24,20,24,20"
    const val DESCRIPTION = "$CAPTION; $FRAMELESS"
    const val VERSION = "font: \$monospaced.font; border: 3,7,3,7,\$Component.borderColor,1,8"
    const val RESOURCES = "$CARD; border: 1,1,1,1,\$Component.borderColor,1,12"
    const val DEVELOPER = "$CARD; border: 18,20,18,14,\$Component.borderColor,1,12"
    const val LINK = "$LINK_BUTTON; iconTextGap: 6"
    const val RESOURCE_LINK =
        "$LINK_BUTTON; iconTextGap: 14; font: bold +1; toolbar.margin: 16,18,16,18; toolbar.spacingInsets: 0,0,0,0"
}

internal fun <T : JComponent> T.styled(style: String): T = apply { putClientProperty(STYLE, style) }
