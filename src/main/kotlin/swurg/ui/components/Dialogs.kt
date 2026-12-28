package swurg.ui.components

import burp.api.montoya.logging.Logging
import kotlinx.coroutines.CancellationException
import swurg.logFailure
import java.awt.Component
import javax.swing.JOptionPane

internal fun Component.confirmDestructiveAction(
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

internal fun Component.showError(
    title: String,
    message: String,
) = JOptionPane.showMessageDialog(this, message, title, JOptionPane.ERROR_MESSAGE)

internal inline fun Component.runAction(
    logging: Logging,
    title: String,
    advice: String,
    action: () -> Unit,
) {
    try {
        action()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (e: Exception) {
        logging.logFailure(title, e)
        showError(title, advice)
    }
}
