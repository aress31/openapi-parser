package swurg.parser

import burp.api.montoya.persistence.Preferences
import com.formdev.flatlaf.FlatClientProperties.PLACEHOLDER_TEXT
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_LEADING_COMPONENT
import com.formdev.flatlaf.FlatClientProperties.TEXT_FIELD_TRAILING_COMPONENT
import com.formdev.flatlaf.util.SystemFileChooser
import com.formdev.flatlaf.util.SystemFileChooser.APPROVE_OPTION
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

internal class DocumentField(
    preferences: Preferences,
) : JTextField() {
    private val recentFiles = RecentFiles(preferences)
    private val recentButton =
        JButton().apply {
            icon = themedIcon(Feather.CLOCK)
            toolTipText = "Recent files"
            accessibleContext.accessibleName = toolTipText
            isEnabled = recentFiles.paths.isNotEmpty()
            addActionListener { recentMenu().show(this, 0, height) }
        }
    private val metadataLabel =
        JLabel().styled(Styles.FIELD_SUFFIX).apply {
            icon = themedIcon(Feather.INFO)
            isVisible = false
        }

    var metadata: String?
        get() = metadataLabel.toolTipText
        set(value) {
            metadataLabel.toolTipText = value
            metadataLabel.isVisible = !value.isNullOrBlank()
        }

    init {
        styled(Styles.FIELD)
        putClientProperty(PLACEHOLDER_TEXT, "JSON or YAML file path or URL")
        putClientProperty(TEXT_FIELD_LEADING_COMPONENT, recentButton)
        putClientProperty(TEXT_FIELD_TRAILING_COMPONENT, metadataLabel)
    }

    fun browse() {
        val chooser =
            SystemFileChooser().apply {
                stateStoreID = "swurg.open"
                dialogTitle = "Open API document"
                addChoosableFileFilter(FileNameExtensionFilter("OpenAPI documents", "json", "yml", "yaml"))
                recentFiles.paths.firstOrNull()?.let { currentDirectory = File(it).parentFile }
            }
        if (chooser.showOpenDialog(this) != APPROVE_OPTION) return
        selectFile(chooser.selectedFile.absolutePath)
    }

    private fun recentMenu() =
        JPopupMenu().styled(Styles.POPUP).apply {
            for (path in recentFiles.paths) {
                add(path).styled(Styles.MENU_ITEM).addActionListener { selectFile(path) }
            }
        }

    private fun selectFile(path: String) {
        recentFiles.remember(path)
        recentButton.isEnabled = true
        text = path
        requestFocusInWindow()
    }
}
