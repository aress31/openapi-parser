package swurg.parser.document

import burp.api.montoya.persistence.Preferences

private const val FILE_HISTORY_KEY = "fileHistory"
private const val LEGACY_PREFERENCES_NODE = "swurg.gui.components.HistoryFileChooser"
private const val MAX_HISTORY_SIZE = 10

internal class RecentFiles(
    private val preferences: Preferences,
) {
    val paths: Set<String>
        field = readHistory()

    fun remember(path: String) {
        paths.addFirst(path)
        if (paths.size > MAX_HISTORY_SIZE) paths.removeLast()
        preferences.setString(FILE_HISTORY_KEY, paths.joinToString("\n"))
    }

    private fun readHistory() =
        (preferences.getString(FILE_HISTORY_KEY) ?: legacyHistory())
            .lineSequence()
            .filter(String::isNotBlank)
            .distinct()
            .take(MAX_HISTORY_SIZE)
            .toCollection(linkedSetOf())

    // Read the former Java preferences until the first selection is saved through Burp.
    private fun legacyHistory(): String =
        java.util.prefs.Preferences
            .userRoot()
            .node(LEGACY_PREFERENCES_NODE)
            .get(FILE_HISTORY_KEY, "")
}
