package swurg.ui.theme

import com.formdev.flatlaf.FlatClientProperties.STYLE
import java.awt.Color
import javax.swing.JComponent
import javax.swing.UIManager
import kotlin.math.roundToInt

/** Component styles for this extension. Burp owns the application look and feel. */
internal object Styles {
    // Shared spacing. MigLayout and FlatLaf scale these values automatically.
    const val SIDE_INSET = 16
    const val CONTROL_GAP = 10

    // Only the brand accent is fixed. Derive muted text from the active theme.
    private const val ACCENT_HEX = "#f57534"
    val accent: Color = Color.decode(ACCENT_HEX)
    const val MUTED = "foreground: mix(\$Label.foreground,\$Panel.background,72%)"

    // Tabs and branding
    private const val UNDERLINE = "underlineColor: $ACCENT_HEX; inactiveUnderlineColor: $ACCENT_HEX"
    const val TABS =
        "font: bold +1; textIconGap: 8; " +
            "tabSelectionHeight: 3; tabSelectionArc: 4; tabSelectionInsets: 0,8,0,8; $UNDERLINE"
    const val REQUEST_TABS = "font: bold; tabSelectionHeight: 2; $UNDERLINE"
    const val BRAND = "font: bold +4"
    const val VERSION = "border: 3,7,3,7,\$Component.borderColor,1,8"

    // Empty states
    const val EMPTY_TITLE = "font: bold +8"
    const val EMPTY_ACTION = "font: bold +1; margin: 7,14,7,14; iconTextGap: 8; arc: 10"

    // Toolbars and status bar
    const val TOOLBAR_INSETS = "border: 10,$SIDE_INSET,2,$SIDE_INSET"
    const val TOOLBAR = "$TOOLBAR_INSETS; focusableButtons: true"
    const val TOOLBAR_TITLE = "font: bold +2; iconTextGap: 9"
    const val TOOLBAR_BUTTON = "arc: 6; toolbar.margin: 5,6,5,6; iconTextGap: 7; focusable: true"
    const val TOOL_TOGGLE =
        "arc: 8; toolbar.margin: 5,9,5,9; toolbar.selectedBackground: \$Table.selectionBackground; " +
            "toolbar.selectedForeground: \$Table.selectionForeground"
    const val STATUS = "$MUTED; border: 10,$SIDE_INSET,10,$SIDE_INSET; iconTextGap: 8"

    // Document input and filters
    const val BUTTON = "arc: 10; margin: 5,12,5,12"
    const val FIELD = "arc: 10; margin: 5,8,5,8; iconTextGap: 6"
    const val FIELD_ACTION = "font: bold; toolbar.margin: 2,9,2,9"
    const val FIELD_ERROR = "font: bold; border: 0,4,0,6"
    const val FILTER_BAR = "border: 6,$SIDE_INSET,10,$SIDE_INSET"
    const val COLUMN_FILTER = "arc: 10; padding: 4,10,4,6"

    // Tables and request preview
    const val CELL_PADDING = 8
    private const val CELL_HEIGHT = 30
    private const val CELL_MARGINS = "cellMargins: 0,$CELL_PADDING,0,$CELL_PADDING"
    private const val SELECTION = "selectionInsets: 1,3,1,3; selectionArc: 8"
    const val TABLE = "rowHeight: $CELL_HEIGHT; $CELL_MARGINS; showHorizontalLines: false; showVerticalLines: false; $SELECTION"
    const val HEADER = "height: $CELL_HEIGHT; $CELL_MARGINS; font: bold"
    const val SCROLL = "arc: 10"
    const val SPLIT = "dividerSize: 8; style: grip; gripDotCount: 4; gripDotSize: 2; gripGap: 3"

    // Popup menus
    const val POPUP = "borderInsets: 5,1,5,1"
    const val MENU_ITEM = "margin: 4,9,4,9; selectionInsets: 0,3,0,3; selectionArc: 6"
}

internal fun <T : JComponent> T.styled(style: String): T = apply { putClientProperty(STYLE, style) }

// Read the host's scale for custom painting. Initialising our own UIScale would install global listeners.
internal fun scaled(size: Int): Int = (size * (UIManager.get("laf.scaleFactor") as? Float ?: 1f)).roundToInt()
