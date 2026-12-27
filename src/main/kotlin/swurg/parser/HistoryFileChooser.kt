package swurg.parser

import burp.api.montoya.persistence.Preferences
import java.awt.Dimension
import java.io.File
import javax.swing.JFileChooser
import javax.swing.JList
import javax.swing.JScrollPane
import javax.swing.ListSelectionModel
import javax.swing.filechooser.FileNameExtensionFilter

private const val FILE_HISTORY_KEY = "fileHistory"
private const val LEGACY_PREFERENCES_NODE = "swurg.gui.components.HistoryFileChooser"
private const val MAX_HISTORY_SIZE = 10

internal class HistoryFileChooser(
    private val preferences: Preferences,
) : JFileChooser() {
    private val paths =
        preferences.fileHistory
            .lineSequence()
            .filter(String::isNotBlank)
            .take(MAX_HISTORY_SIZE)
            .toCollection(linkedSetOf())

    init {
        paths.firstOrNull()?.let { currentDirectory = File(it).parentFile }

        fileFilter = FileNameExtensionFilter("OpenAPI JSON or YAML File (*.json, *.yml, *.yaml)", "json", "yml", "yaml")
        val recent =
            JList(paths.toTypedArray()).apply {
                selectionMode = ListSelectionModel.SINGLE_SELECTION
                addListSelectionListener { event ->
                    if (!event.valueIsAdjusting && !isSelectionEmpty) selectedFile = File(selectedValue)
                }
            }
        accessory = JScrollPane(recent).apply { preferredSize = Dimension(300, 200) }
    }

    override fun approveSelection() {
        paths.addFirst(selectedFile?.absolutePath ?: return)
        if (paths.size > MAX_HISTORY_SIZE) paths.removeLast()
        preferences.fileHistory = paths.joinToString("\n")
        super.approveSelection()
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
