package swurg.parser

import burp.api.montoya.persistence.Preferences

private const val FILE_HISTORY_KEY = "fileHistory"
private const val LEGACY_PREFERENCES_NODE = "swurg.gui.components.HistoryFileChooser"
private const val MAX_HISTORY_SIZE = 10

internal class RecentFiles(
    private val preferences: Preferences,
) {
    private val history =
        (preferences.getString(FILE_HISTORY_KEY) ?: legacyHistory())
            .lineSequence()
            .filter(String::isNotBlank)
            .distinct()
            .take(MAX_HISTORY_SIZE)
            .toCollection(linkedSetOf())

    val paths: Set<String>
        get() = history

    fun remember(path: String) {
        history.addFirst(path)
        if (history.size > MAX_HISTORY_SIZE) history.removeLast()
        preferences.setString(FILE_HISTORY_KEY, history.joinToString("\n"))
    }

    // Read the former Java preferences until the first selection is saved through Burp.
    private fun legacyHistory(): String =
        java.util.prefs.Preferences
            .userRoot()
            .node(LEGACY_PREFERENCES_NODE)
            .get(FILE_HISTORY_KEY, "")
}
