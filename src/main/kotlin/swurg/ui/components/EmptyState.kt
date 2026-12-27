package swurg.ui.components

import com.formdev.flatlaf.extras.components.FlatLabel
import com.formdev.flatlaf.extras.components.FlatLabel.LabelType
import net.miginfocom.swing.MigLayout
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel

internal class EmptyState(
    illustration: String,
    heading: String,
    text: String,
    action: JButton? = null,
    footnote: String? = null,
) : JPanel(MigLayout("insets 0, gap 0, wrap 1, align center center, hidemode 3, novisualpadding", "[center]")) {
    private val firstLine = messageLine()
    private val continuation = messageLine()

    var message: String = ""
        set(value) {
            field = value
            firstLine.text = value.substringBefore('\n')
            continuation.text = value.substringAfter('\n', "")
            continuation.isVisible = continuation.text.isNotEmpty()
        }

    init {
        message = text
        add(SvgImage(illustration, 260, 154))
        add(JLabel(heading).styled(Styles.EMPTY_TITLE), "gaptop 16")
        add(firstLine, "gaptop 8")
        add(continuation)
        action?.let { add(it.styled(Styles.EMPTY_ACTION), "gaptop 20") }
        footnote?.let { add(JLabel(it).styled(Styles.MUTED), "gaptop 24") }
    }

    private fun messageLine() =
        FlatLabel().apply {
            labelType = LabelType.large
            style = Styles.MUTED
        }
}
