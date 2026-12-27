package swurg.parser

import burp.api.montoya.persistence.Preferences
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.onTextChange
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import java.awt.CardLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.SwingConstants

internal class DocumentBar(
    preferences: Preferences,
    private val model: ParserTableModel,
    onClear: () -> Unit,
    onLoad: (String) -> Unit,
) : JPanel(CardLayout()) {
    private val cards get() = layout as CardLayout
    private val input = DocumentField(preferences)
    private val back = toolbarButton(Feather.ARROW_LEFT, "Back to loaded documents") { cards.show(this, "summary") }
    private val title =
        JLabel().styled(Styles.DOCUMENT).apply {
            putClientProperty("html.disable", true)
            icon = themedIcon(Feather.FILE_TEXT) { Styles.accent }
        }
    private val version = JLabel().styled(Styles.VERSION).apply { putClientProperty("html.disable", true) }
    private val server = JLabel().styled(Styles.MUTED).apply { putClientProperty("html.disable", true) }

    var resource: String by input::text

    init {
        val browse =
            JButton("Browse").styled(Styles.BUTTON).apply {
                icon = themedIcon(Feather.FOLDER)
                addActionListener { input.browse() }
            }
        val load =
            JButton("Load").styled(Styles.LOAD).apply {
                isEnabled = false
                addActionListener { onLoad(resource) }
            }
        input.addActionListener { load.doClick(0) }
        input.onTextChange { load.isEnabled = it.isNotBlank() }
        val addDocument =
            toolbarButton(Feather.PLUS, "Add another API document", "Add document…") {
                showInput()
                input.selectAll()
                input.requestFocusInWindow()
            }
        val close =
            toolbarButton(Feather.TRASH_2, "Clear all requests and parameter edits") {
                if (confirmClear()) onClear()
            }

        styled(Styles.DOCUMENT_BAR)
        add(
            bar().apply {
                add(back)
                add(JLabel("Document").apply { labelFor = input })
                add(input, "growx, pushx, wmin 0")
                add(browse, "sgx actions")
                add(load, "sgx actions")
            },
            "input",
        )
        add(
            bar().apply {
                add(title, "wmin 0")
                add(version, "wmax 140")
                add(server, "gapleft 4, pushx, wmin 0")
                add(addDocument)
                add(JSeparator(SwingConstants.VERTICAL), "h 16!")
                add(close)
            },
            "summary",
        )
        model.onRowsChanged(::refresh)
        refresh()
    }

    fun showInput() = cards.show(this, "input")

    private fun refresh() {
        back.isVisible = model.rowCount > 0
        if (!back.isVisible) return showInput()

        val documents = model.documents
        val document = documents.singleOrNull()
        val servers = model.servers
        title.text = document?.title ?: "${documents.size} documents"
        title.toolTipText = documents.joinToString("  |  ") { it.metadata }
        version.text = document?.version
        version.toolTipText = document?.version?.let { "Version $it" }
        version.isVisible = version.text != null
        server.text = servers.singleOrNull() ?: "${servers.size} servers"
        server.toolTipText = servers.joinToString()
        cards.show(this, "summary")
    }

    private fun confirmClear() =
        JOptionPane.showConfirmDialog(
            this,
            "Clear all loaded requests and parameter edits?",
            "Clear log",
            JOptionPane.OK_CANCEL_OPTION,
        ) == JOptionPane.OK_OPTION

    private fun bar() = JPanel(MigLayout("insets 0, fillx, gap 10, hidemode 3, novisualpadding"))
}
