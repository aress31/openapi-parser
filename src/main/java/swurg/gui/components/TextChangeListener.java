package swurg.gui.components;

import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

public record TextChangeListener(Runnable update) implements DocumentListener {
    @Override
    public void insertUpdate(DocumentEvent event) {
        update.run();
    }

    @Override
    public void removeUpdate(DocumentEvent event) {
        update.run();
    }

    @Override
    public void changedUpdate(DocumentEvent event) {
        update.run();
    }
}
