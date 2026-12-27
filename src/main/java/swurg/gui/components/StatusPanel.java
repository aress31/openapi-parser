package swurg.gui.components;

import java.time.Year;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.UIManager;

public final class StatusPanel extends JPanel {
    private static final String COPYRIGHT = String.format(
            "<html>Copyright \u00a9 2016 - %s Alexandre Teyar, Aegis Cyber &lt;<a href=\"https://aegiscyber.co.uk\">www.aegiscyber.co.uk</a>&gt;. All Rights Reserved.</html>",
            Year.now());

    private final JLabel statusLabel = new JLabel(COPYRIGHT);

    public StatusPanel() {
        add(statusLabel);
    }

    public void reset() {
        statusLabel.setForeground(UIManager.getColor("TextField.foreground"));
        statusLabel.setText(COPYRIGHT);
    }

    public void showError(String message) {
        statusLabel.setForeground(UIManager.getColor("BurpPalette.red1"));
        statusLabel.setText(message);
    }
}
