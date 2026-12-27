package swurg.parser

import burp.api.montoya.persistence.Preferences
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import java.awt.BorderLayout
import java.awt.GridLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel

internal class DocumentBar(
    preferences: Preferences,
    onLoad: (String) -> Unit,
) : JPanel(BorderLayout(8, 0)) {
    private val input = DocumentField(preferences)

    var resource: String by input::text
    var metadata: String? by input::metadata

    init {
        styled(Styles.TOOLBAR)
        add(JLabel("Document").apply { labelFor = input }, BorderLayout.WEST)
        add(input)

        val browse = JButton("Browse").styled(Styles.BUTTON).apply { addActionListener { input.browse() } }
        val load =
            JButton("Load").styled(Styles.LOAD).apply {
                isEnabled = false
                addActionListener { onLoad(resource) }
            }
        input.addActionListener { load.doClick(0) }
        input.onTextChange { load.isEnabled = it.isNotBlank() }

        val buttons =
            JPanel(GridLayout(1, 2, 8, 0)).apply {
                add(browse)
                add(load)
            }
        add(buttons, BorderLayout.EAST)
    }
}
