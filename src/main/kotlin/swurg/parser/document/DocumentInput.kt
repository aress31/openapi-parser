package swurg.parser.document

import burp.api.montoya.persistence.Preferences
import com.formdev.flatlaf.extras.components.FlatButton
import com.formdev.flatlaf.extras.components.FlatPopupMenu
import com.formdev.flatlaf.extras.components.FlatTextField
import com.formdev.flatlaf.util.SystemFileChooser
import com.formdev.flatlaf.util.SystemFileChooser.APPROVE_OPTION
import com.formdev.flatlaf.util.SystemFileChooser.FileNameExtensionFilter
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.item
import swurg.ui.components.onTextChange
import swurg.ui.components.toolbarButton
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.io.File
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.KeyStroke

internal class DocumentInput(
    preferences: Preferences,
    private val onOpen: (String) -> Unit,
    onCancel: () -> Unit,
) : JPanel(MigLayout("insets 0, fillx, gapx ${Styles.CONTROL_GAP}!, hidemode 3, novisualpadding", "", "[fill]")) {
    private val recentFiles = RecentFiles(preferences)
    private val recentButton =
        toolbarButton(Feather.CLOCK, "Open a recent file", action = ::showRecentFiles).apply {
            isVisible = recentFiles.paths.isNotEmpty()
        }
    private val locationField =
        FlatTextField().apply {
            style = Styles.FIELD
            placeholderText = "Paste a URL or file path"
            accessibleContext.accessibleName = "Document URL or file path"
            leadingComponent = recentButton
            isShowClearButton = true
            addActionListener { text.trim().takeIf(String::isNotEmpty)?.let(onOpen) }
        }
    private val cancel =
        FlatButton().apply {
            text = "Cancel"
            isVisible = false
            buttonType = FlatButton.ButtonType.toolBarButton
            toolTipText = "Cancel adding a document (Esc)"
            addActionListener { onCancel() }
        }

    var resource: String by locationField::text

    var canCancel: Boolean
        get() = cancel.isVisible
        set(value) {
            cancel.isVisible = value
        }

    init {
        styled(Styles.TOOLBAR_INSETS)
        val file =
            FlatButton().apply {
                text = "Open file…"
                style = Styles.BUTTON
                icon = themedIcon(Feather.FOLDER)
                addActionListener { chooseFile() }
            }
        val open =
            FlatButton().apply {
                text = "Open"
                style = Styles.FIELD_ACTION
                isVisible = false
                toolTipText = "Open this URL or path (Enter)"
                addActionListener { locationField.postActionEvent() }
            }
        locationField.trailingComponent = open
        locationField.onTextChange { open.isVisible = it.isNotBlank() }
        registerKeyboardAction({ if (canCancel) cancel.doClick(0) }, KeyStroke.getKeyStroke("ESCAPE"), WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
        add(file)
        add(JLabel("or").styled(Styles.MUTED))
        add(locationField, "growx, pushx, w 150:460:620")
        add(cancel)
    }

    fun startAdding() {
        resource = ""
        locationField.requestFocusInWindow()
    }

    private fun chooseFile() {
        val chooser =
            SystemFileChooser().apply {
                stateStoreID = "swurg.open"
                dialogTitle = "Open API document"
                addChoosableFileFilter(FileNameExtensionFilter("OpenAPI documents", "json", "yml", "yaml"))
                recentFiles.paths.firstOrNull()?.let { currentDirectory = File(it).parentFile }
            }
        if (chooser.showOpenDialog(this) != APPROVE_OPTION) return
        openFile(chooser.selectedFile.absolutePath)
    }

    private fun showRecentFiles() {
        FlatPopupMenu().apply {
            style = Styles.POPUP
            for (path in recentFiles.paths) item(path) { openFile(path) }
            show(locationField, 0, locationField.height)
        }
    }

    private fun openFile(path: String) {
        recentFiles.remember(path)
        recentButton.isVisible = true
        onOpen(path)
    }
}
