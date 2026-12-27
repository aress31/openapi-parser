package swurg.gui.tables;

import java.awt.BorderLayout;
import java.util.regex.PatternSyntaxException;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.RowFilter;
import javax.swing.table.TableRowSorter;
import swurg.gui.components.TextChangeListener;

final class FilterPanel extends JPanel {
    private final TableRowSorter<?> sorter;
    private final JTextField filter = new JTextField(32);
    private final JLabel hits = new JLabel();

    FilterPanel(TableRowSorter<?> sorter) {
        super(new BorderLayout(6, 0));
        setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        this.sorter = sorter;
        JLabel label = new JLabel("Filter (regex, case-sensitive):");
        label.setLabelFor(filter);
        add(label, BorderLayout.WEST);
        add(filter, BorderLayout.CENTER);
        add(hits, BorderLayout.EAST);

        filter.getDocument().addDocumentListener(new TextChangeListener(this::updateFilter));
        sorter.addRowSorterListener(event -> updateCount());
    }

    private void updateFilter() {
        String regex = filter.getText();
        try {
            if (regex.isBlank()) {
                sorter.setRowFilter(null);
                hits.setText("");
            } else {
                sorter.setRowFilter(RowFilter.regexFilter(regex));
            }
            filter.setToolTipText(null);
        } catch (PatternSyntaxException e) {
            sorter.setRowFilter(null);
            filter.setToolTipText(e.getDescription());
            hits.setText("Invalid regex");
        }
    }

    private void updateCount() {
        if (sorter.getRowFilter() == null) return;
        int count = sorter.getViewRowCount();
        hits.setText(count == 1 ? "1 hit" : count + " hits");
    }
}
