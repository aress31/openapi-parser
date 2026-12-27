package swurg.gui;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Insets;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.UIManager;

final class EmptyState extends JPanel {
    private final JLabel message = new JLabel("", JLabel.CENTER);
    private final JLabel continuation = new JLabel("", JLabel.CENTER);

    EmptyState(String illustration, String heading, String text) {
        this(illustration, heading, text, null, null);
    }

    EmptyState(String illustration, String heading, String text, JButton action, String footnote) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        add(Box.createVerticalGlue());

        var image = new SvgImage(illustration, 260, 154, "");
        image.setMaximumSize(image.getPreferredSize());
        image.setMinimumSize(new Dimension());
        addRow(image, 0);

        JLabel title = new JLabel(heading);
        float size = title.getFont().getSize2D();
        title.setFont(title.getFont().deriveFont(Font.BOLD, size + 9));
        addRow(title, 16);

        setMessage(text);
        styleCaption(message, size + 2);
        addRow(message, 8);
        styleCaption(continuation, size + 2);
        addRow(continuation, 0);

        if (action != null) {
            action.setMargin(new Insets(8, 14, 8, 14));
            action.setFont(action.getFont().deriveFont(Font.BOLD, size + 1));
            addRow(action, 20);
            JLabel formats = new JLabel(footnote);
            styleCaption(formats, size);
            addRow(formats, 24);
        }
        add(Box.createVerticalGlue());
    }

    void setMessage(String text) {
        String[] lines = text.split("\n", 2);
        message.setText(lines[0]);
        continuation.setText(lines.length == 2 ? lines[1] : "");
        continuation.setVisible(lines.length == 2);
    }

    private void addRow(JComponent component, int gap) {
        component.setAlignmentX(CENTER_ALIGNMENT);
        if (gap > 0) add(Box.createVerticalStrut(gap));
        add(component);
    }

    private void styleCaption(JLabel label, float size) {
        label.setFont(label.getFont().deriveFont(Font.PLAIN, size));
        label.setForeground(captionColor());
        addPropertyChangeListener("background", event -> label.setForeground(captionColor()));
    }

    private Color captionColor() {
        Color background = getBackground();
        if (background == null) return UIManager.getColor("Label.foreground");
        return background.getGreen() < 128 ? new Color(0xb1b8c4) : new Color(0x586374);
    }
}
