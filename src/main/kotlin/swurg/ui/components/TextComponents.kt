package swurg.ui.components

import javax.swing.JComponent
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.text.JTextComponent

// Set this before assigning text from a document, URL or local file.
internal fun <T : JComponent> T.plainText(): T = apply { putClientProperty("html.disable", true) }

internal fun JTextComponent.onTextChange(update: (String) -> Unit) {
    document.addDocumentListener(
        object : DocumentListener {
            override fun insertUpdate(event: DocumentEvent) = update(text)

            override fun removeUpdate(event: DocumentEvent) = update(text)

            override fun changedUpdate(event: DocumentEvent) = update(text)
        },
    )
}
