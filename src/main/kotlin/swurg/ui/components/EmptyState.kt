package swurg.ui.components

import java.awt.Dimension
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JPanel

internal class EmptyState(
    illustration: String,
    heading: String,
    text: String,
    action: JButton? = null,
    footnote: String? = null,
) : JPanel() {
    private val firstLine = JLabel("", JLabel.CENTER)
    private val continuation = JLabel("", JLabel.CENTER)

    var message: String = ""
        set(value) {
            field = value
            firstLine.text = value.substringBefore('\n')
            continuation.text = value.substringAfter('\n', "")
            continuation.isVisible = continuation.text.isNotEmpty()
        }

    init {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        add(Box.createVerticalGlue())
        addRow(SvgImage(illustration, 260, 154).apply { minimumSize = Dimension() })

        addRow(JLabel(heading).styled(Styles.EMPTY_TITLE), 16)
        message = text
        addRow(firstLine.styled(Styles.EMPTY_MESSAGE), 8)
        addRow(continuation.styled(Styles.EMPTY_MESSAGE))
        action?.let { addRow(it.styled(Styles.SAMPLE), 20) }
        footnote?.let { addRow(JLabel(it).styled(Styles.MUTED), 24) }
        add(Box.createVerticalGlue())
    }

    private fun addRow(
        component: JComponent,
        gap: Int = 0,
    ) {
        component.alignmentX = CENTER_ALIGNMENT
        if (gap > 0) add(Box.createVerticalStrut(gap))
        add(component)
    }
}
