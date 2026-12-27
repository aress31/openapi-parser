package swurg.gui.components;

import java.awt.Dimension;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.prefs.Preferences;
import java.util.stream.Collectors;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JList;
import javax.swing.JScrollPane;
import javax.swing.ListSelectionModel;
import javax.swing.filechooser.FileNameExtensionFilter;

public class HistoryFileChooser extends JFileChooser {

    private static final String FILE_HISTORY_KEY = "fileHistory";
    private static final int MAX_HISTORY_SIZE = 10;

    private final List<File> fileHistory = new ArrayList<>();
    private final Preferences preferences;

    public HistoryFileChooser(String currentDirectoryPath) {
        super(currentDirectoryPath);
        preferences = Preferences.userRoot().node(getClass().getName());
        preferences
                .get(FILE_HISTORY_KEY, "")
                .lines()
                .filter(path -> !path.isEmpty())
                .map(File::new)
                .forEach(fileHistory::add);
        setFileFilter(createFileFilter());
        setAccessory(createHistoryAccessory());
    }

    private FileNameExtensionFilter createFileFilter() {
        return new FileNameExtensionFilter("OpenAPI JSON or YAML File (*.json, *.yml, *.yaml)", "json", "yml", "yaml");
    }

    public void addFileToHistory(File file) {
        if (!fileHistory.contains(file)) {
            fileHistory.addFirst(file);
            if (fileHistory.size() > MAX_HISTORY_SIZE) fileHistory.removeLast();
            preferences.put(
                    FILE_HISTORY_KEY,
                    fileHistory.stream().map(File::getAbsolutePath).collect(Collectors.joining("\n")));
        }
    }

    private JComponent createHistoryAccessory() {
        // Create the JList with the file history
        JList<File> fileList = new JList<>(fileHistory.toArray(new File[0]));
        fileList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        fileList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                File selectedFile = fileList.getSelectedValue();
                setSelectedFile(selectedFile);
            }
        });

        // Wrap the JList inside a JScrollPane for better display and scrolling
        JScrollPane scrollPane = new JScrollPane(fileList);
        scrollPane.setPreferredSize(new Dimension(300, 200));

        return scrollPane;
    }
}
