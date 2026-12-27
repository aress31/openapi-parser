package swurg.ui.components

import java.awt.Color
import java.awt.Dimension
import java.awt.Font
import java.awt.Insets
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.UIManager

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

    private val captionColor: Color
        get() {
            val color = background ?: return UIManager.getColor("Label.foreground")
            return if (color.green < 128) Color(0xb1b8c4) else Color(0x586374)
        }

    init {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        add(Box.createVerticalGlue())
        addRow(SvgImage(illustration, 260, 154).apply { minimumSize = Dimension() })

        val title = JLabel(heading)
        val size = title.font.size2D
        title.font = title.font.deriveFont(Font.BOLD, size + 9)
        addRow(title, 16)

        message = text
        addRow(firstLine.caption(size + 2), 8)
        addRow(continuation.caption(size + 2))

        action?.let {
            it.margin = Insets(8, 14, 8, 14)
            it.font = it.font.deriveFont(Font.BOLD, size + 1)
            addRow(it, 20)
        }
        footnote?.let { addRow(JLabel(it).caption(size), 24) }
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

    private fun JLabel.caption(size: Float) =
        apply {
            font = font.deriveFont(Font.PLAIN, size)
            foreground = captionColor
            this@EmptyState.addPropertyChangeListener("background") { foreground = captionColor }
        }
}
