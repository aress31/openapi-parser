package swurg.parser

import burp.api.montoya.persistence.Preferences
import com.formdev.flatlaf.FlatClientProperties.PLACEHOLDER_TEXT
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_LEADING_COMPONENT
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_TRAILING_COMPONENT
import com.formdev.flatlaf.util.SystemFileChooser
import com.formdev.flatlaf.util.SystemFileChooser.FileNameExtensionFilter
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.io.File
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPopupMenu
import javax.swing.JTextField

private const val FILE_HISTORY_KEY = "fileHistory"
private const val LEGACY_PREFERENCES_NODE = "swurg.gui.components.HistoryFileChooser"
private const val MAX_HISTORY_SIZE = 10

internal class DocumentField(
    private val preferences: Preferences,
) : JTextField() {
    private val paths =
        preferences.fileHistory
            .lineSequence()
            .filter(String::isNotBlank)
            .distinct()
            .take(MAX_HISTORY_SIZE)
            .toCollection(linkedSetOf())

    private val recent =
        JButton().apply {
            icon = themedIcon(Feather.CLOCK)
            toolTipText = "Recent files"
            accessibleContext.accessibleName = toolTipText
            isEnabled = paths.isNotEmpty()
            addActionListener { recentMenu().show(this, 0, height) }
        }
    private val info =
        JLabel().styled(Styles.FIELD_SUFFIX).apply {
            icon = themedIcon(Feather.INFO)
            isVisible = false
        }

    var metadata: String?
        get() = info.toolTipText
        set(value) {
            info.toolTipText = value
            info.isVisible = !value.isNullOrBlank()
        }

    init {
        styled(Styles.FIELD)
        putClientProperty(PLACEHOLDER_TEXT, "JSON or YAML file path or URL")
        putClientProperty(TEXT_FIELD_LEADING_COMPONENT, recent)
        putClientProperty(TEXT_FIELD_TRAILING_COMPONENT, info)
    }

    fun browse() {
        val chooser =
            SystemFileChooser().apply {
                stateStoreID = "swurg.open"
                dialogTitle = "Open API document"
                addChoosableFileFilter(FileNameExtensionFilter("OpenAPI documents", "json", "yml", "yaml"))
                paths.firstOrNull()?.let { currentDirectory = File(it).parentFile }
            }
        if (chooser.showOpenDialog(this) == SystemFileChooser.APPROVE_OPTION) selectFile(chooser.selectedFile.absolutePath)
    }

    private fun recentMenu() =
        JPopupMenu().styled(Styles.POPUP).apply {
            for (path in paths) {
                add(path).styled(Styles.MENU_ITEM).addActionListener { selectFile(path) }
            }
        }

    private fun selectFile(path: String) {
        paths.addFirst(path)
        if (paths.size > MAX_HISTORY_SIZE) paths.removeLast()
        preferences.fileHistory = paths.joinToString("\n")
        recent.isEnabled = true
        text = path
        requestFocusInWindow()
    }
}

// Fall back to the original Java preferences until the first selection is saved through Burp.
private var Preferences.fileHistory: String
    get() =
        getString(FILE_HISTORY_KEY)
            ?: java.util.prefs.Preferences
                .userRoot()
                .node(LEGACY_PREFERENCES_NODE)
                .get(FILE_HISTORY_KEY, "")
    set(value) {
        setString(FILE_HISTORY_KEY, value)
    }
