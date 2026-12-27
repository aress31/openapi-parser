package swurg.parser

import burp.api.montoya.persistence.Preferences
import net.miginfocom.swing.MigLayout
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel

internal class DocumentBar(
    preferences: Preferences,
    onLoad: (String) -> Unit,
) : JPanel(MigLayout("insets 0, fillx, gap 8, novisualpadding")) {
    private val input = DocumentField(preferences)

    var resource: String by input::text
    var metadata: String? by input::metadata

    init {
        val browseButton = JButton("Browse").styled(Styles.BUTTON).apply { addActionListener { input.browse() } }
        val loadButton =
            JButton("Load").styled(Styles.LOAD).apply {
                isEnabled = false
                addActionListener { onLoad(resource) }
            }
        input.addActionListener { loadButton.doClick(0) }
        input.onTextChange { loadButton.isEnabled = it.isNotBlank() }

        styled(Styles.TOOLBAR)
        add(JLabel("Document").apply { labelFor = input })
        add(input, "growx, pushx")
        add(browseButton, "sgx actions")
        add(loadButton, "sgx actions")
    }
}
