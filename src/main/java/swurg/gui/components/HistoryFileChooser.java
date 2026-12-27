package swurg.gui.components;

import burp.api.montoya.persistence.Preferences;
import java.awt.Dimension;
import java.io.File;
import java.util.LinkedHashSet;
import java.util.Objects;
import javax.swing.JFileChooser;
import javax.swing.JList;
import javax.swing.JScrollPane;
import javax.swing.ListSelectionModel;
import javax.swing.filechooser.FileNameExtensionFilter;

public final class HistoryFileChooser extends JFileChooser {
    private static final String FILE_HISTORY_KEY = "fileHistory";
    private static final int MAX_HISTORY_SIZE = 10;

    private final Preferences preferences;
    private final LinkedHashSet<String> paths = new LinkedHashSet<>();

    public HistoryFileChooser(Preferences preferences) {
        this.preferences = preferences;
        // Keep existing users' recent files until the first selection is saved through Burp.
        String history = Objects.requireNonNullElseGet(
                preferences.getString(FILE_HISTORY_KEY),
                () -> java.util.prefs.Preferences.userRoot()
                        .node(HistoryFileChooser.class.getName())
                        .get(FILE_HISTORY_KEY, ""));
        history.lines().filter(path -> !path.isBlank()).limit(MAX_HISTORY_SIZE).forEach(paths::add);
        if (!paths.isEmpty()) setCurrentDirectory(new File(paths.getFirst()).getParentFile());

        setFileFilter(new FileNameExtensionFilter(
                "OpenAPI JSON or YAML File (*.json, *.yml, *.yaml)", "json", "yml", "yaml"));
        JList<String> recent = new JList<>(paths.toArray(String[]::new));
        recent.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        recent.addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && !recent.isSelectionEmpty()) {
                setSelectedFile(new File(recent.getSelectedValue()));
            }
        });
        JScrollPane scrollPane = new JScrollPane(recent);
        scrollPane.setPreferredSize(new Dimension(300, 200));
        setAccessory(scrollPane);
    }

    @Override
    public void approveSelection() {
        if (getSelectedFile() == null) return;
        paths.addFirst(getSelectedFile().getAbsolutePath());
        if (paths.size() > MAX_HISTORY_SIZE) paths.removeLast();
        preferences.setString(FILE_HISTORY_KEY, String.join("\n", paths));
        super.approveSelection();
    }
}
