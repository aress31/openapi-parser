package swurg.gui.components;

import java.awt.BorderLayout;
import java.util.regex.PatternSyntaxException;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.RowFilter;
import javax.swing.table.TableRowSorter;

public final class FilterPanel extends JPanel {
    private final TableRowSorter<?> sorter;
    private final JTextField filter = new JTextField(32);
    private final JLabel hits = new JLabel();

    private boolean invalid;

    public FilterPanel(TableRowSorter<?> sorter) {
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
            sorter.setRowFilter(regex.isBlank() ? null : RowFilter.regexFilter(regex));
            invalid = false;
            filter.setToolTipText(null);
        } catch (PatternSyntaxException e) {
            invalid = true;
            filter.setToolTipText(e.getDescription());
            sorter.setRowFilter(null);
        }
        updateCount();
    }

    private void updateCount() {
        if (invalid) {
            hits.setText("Invalid regex");
            return;
        }
        if (sorter.getRowFilter() == null) {
            hits.setText("");
            return;
        }
        int count = sorter.getViewRowCount();
        hits.setText(count == 1 ? "1 hit" : count + " hits");
    }
}
