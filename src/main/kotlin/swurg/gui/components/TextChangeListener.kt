package swurg.gui.components

import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.text.JTextComponent

internal fun JTextComponent.onTextChange(update: (String) -> Unit) {
    document.addDocumentListener(
        object : DocumentListener {
            override fun insertUpdate(event: DocumentEvent) = update(text)

            override fun removeUpdate(event: DocumentEvent) = update(text)

            override fun changedUpdate(event: DocumentEvent) = update(text)
        },
    )
}
