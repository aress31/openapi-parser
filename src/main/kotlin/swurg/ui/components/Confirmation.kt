package swurg.ui.components

import java.awt.Component
import javax.swing.JOptionPane

internal fun Component.confirmClear(
    action: String,
    question: String,
): Boolean =
    JOptionPane.showOptionDialog(
        this,
        "$question\nThis cannot be undone.",
        action,
        JOptionPane.OK_CANCEL_OPTION,
        JOptionPane.WARNING_MESSAGE,
        null,
        arrayOf(action, "Cancel"),
        "Cancel",
    ) == JOptionPane.OK_OPTION
