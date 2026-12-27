package swurg.gui.components;

import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public final class TextChangeListener implements DocumentListener {
    private final Runnable update;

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
