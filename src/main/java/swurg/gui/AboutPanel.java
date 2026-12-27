package swurg.gui;

import static swurg.ExtensionInfo.NAME;
import static swurg.ExtensionInfo.VERSION;

import burp.api.montoya.logging.Logging;
import java.awt.BorderLayout;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.io.IOException;
import java.net.URI;
import java.time.Year;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JTextArea;
import javax.swing.SwingConstants;
import javax.swing.border.EmptyBorder;
import org.kordamp.ikonli.feather.Feather;

final class AboutPanel extends JPanel {
    private static final String REPOSITORY = "https://github.com/aress31/openapi-parser";
    private static final String STORE = "https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c";
    private static final String CARD = "background: $Table.background; arc: 12; border: %s,#818b9b50,1,12";
    private static final String MUTED = "[light]foreground: #536073; [dark]foreground: #b4bdca";

    private final Logging logging;

    AboutPanel(Logging logging) {
        super(new BorderLayout());
        this.logging = logging;

        Box column = new Box(BoxLayout.Y_AXIS) {
            @Override
            public Dimension getPreferredSize() {
                Dimension size = super.getPreferredSize();
                size.width = Math.max(size.width, Math.min(800, AboutPanel.this.getWidth() - 64));
                return size;
            }
        };
        column.add(header());
        column.add(Box.createVerticalStrut(14));
        column.add(heading("Project resources", 1));
        column.add(Box.createVerticalStrut(9));
        column.add(resources());
        column.add(Box.createVerticalStrut(22));
        column.add(heading("Developer", 1));
        column.add(Box.createVerticalStrut(9));
        column.add(developer());
        column.add(Box.createVerticalStrut(14));
        column.add(footer());

        for (var item : column.getComponents()) ((JComponent) item).setAlignmentX(LEFT_ALIGNMENT);

        JPanel page = new JPanel(new GridBagLayout());
        page.setBorder(new EmptyBorder(24, 20, 24, 20));
        page.add(column);
        JScrollPane scroll = new JScrollPane(page);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        add(scroll);
    }

    private static Box header() {
        Box header = Box.createHorizontalBox();
        header.add(new SvgImage("/images/logo.svg", 68, 68, ""));
        header.add(Box.createHorizontalStrut(20));

        Box title = Box.createHorizontalBox();
        title.add(heading(NAME, 15));
        title.add(Box.createHorizontalStrut(12));
        JLabel version = new JLabel("v" + VERSION);
        version.setFont(new Font(Font.MONOSPACED, Font.PLAIN, version.getFont().getSize()));
        version.putClientProperty("FlatLaf.style", "border: 3,7,3,7,#818b9b60,1,8");
        title.add(version);
        title.add(Box.createHorizontalGlue());

        JTextArea description = new JTextArea(
                "Inspect requests from Swagger 2.0 and OpenAPI 3.0.x or 3.1.x documents in Burp Suite.", 2, 0);
        description.setLineWrap(true);
        description.setWrapStyleWord(true);
        description.setEditable(false);
        description.setFocusable(false);
        description.setOpaque(false);
        description.setBorder(null);
        styleCaption(description);

        JPanel identity = new JPanel(new BorderLayout(0, 8));
        identity.setOpaque(false);
        identity.add(title, BorderLayout.NORTH);
        identity.add(description);
        identity.setMaximumSize(new Dimension(Integer.MAX_VALUE, identity.getPreferredSize().height));
        header.add(identity);
        return header;
    }

    private JPanel resources() {
        JPanel resources = new JPanel();
        resources.setLayout(new BoxLayout(resources, BoxLayout.Y_AXIS));
        resources.putClientProperty("FlatLaf.style", CARD.formatted("1,1,1,1"));
        resources.add(resource("GitHub repository", Feather.GITHUB, "aress31/openapi-parser", REPOSITORY));
        resources.add(new JSeparator());
        resources.add(resource("BApp Store", Feather.PACKAGE, "PortSwigger", STORE));
        resources.add(new JSeparator());
        resources.add(resource(
                "Questions and feedback", Feather.MESSAGE_SQUARE, "GitHub Discussions", REPOSITORY + "/discussions"));
        resources.add(new JSeparator());
        resources.add(
                resource("Report an issue", Feather.ALERT_CIRCLE, "GitHub Issues", REPOSITORY + "/issues/new/choose"));
        return resources;
    }

    private JButton resource(String title, Feather glyph, String destination, String url) {
        JButton row = link(title, url, glyph);
        row.setHorizontalTextPosition(SwingConstants.TRAILING);
        row.setHorizontalAlignment(SwingConstants.LEADING);
        row.setIconTextGap(14);
        row.setFont(row.getFont().deriveFont(Font.BOLD, row.getFont().getSize2D() + 1));
        row.setBorder(new EmptyBorder(18, 20, 18, 20));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, row.getPreferredSize().height));
        row.setAlignmentX(CENTER_ALIGNMENT);
        row.setLayout(new BorderLayout());
        JLabel target = caption(destination);
        target.setIcon(Icons.themed(Feather.EXTERNAL_LINK, target));
        target.setHorizontalTextPosition(SwingConstants.LEADING);
        target.setIconTextGap(14);
        row.add(target, BorderLayout.LINE_END);
        return row;
    }

    private JPanel developer() {
        JPanel developer = new JPanel();
        developer.setLayout(new BoxLayout(developer, BoxLayout.X_AXIS));
        developer.putClientProperty("FlatLaf.style", CARD.formatted("18,20,18,14"));
        developer.add(new SvgImage("/images/aegis-cyber-icon.svg", 44, 44, ""));
        developer.add(Box.createHorizontalStrut(16));
        JPanel name = new JPanel(new GridLayout(2, 1, 0, 3));
        name.setOpaque(false);
        name.add(heading("Alexandre Teyar", 2));
        name.add(caption("Aegis Cyber"));
        developer.add(name);
        developer.add(Box.createHorizontalGlue());
        developer.add(link("Website", "https://www.aegiscyber.co.uk/"));
        developer.add(link("GitHub", "https://github.com/aress31"));
        developer.add(link("LinkedIn", "https://www.linkedin.com/in/alexandre-teyar/"));
        return developer;
    }

    private Box footer() {
        Box footer = Box.createHorizontalBox();
        footer.add(caption("© 2016–" + Year.now() + " Alexandre Teyar, Aegis Cyber"));
        footer.add(Box.createHorizontalGlue());
        footer.add(link("Apache License 2.0", REPOSITORY + "/blob/main/LICENSE"));
        return footer;
    }

    private static JLabel heading(String text, int increase) {
        JLabel label = new JLabel(text);
        label.setFont(label.getFont().deriveFont(Font.BOLD, label.getFont().getSize2D() + increase));
        return label;
    }

    private static JLabel caption(String text) {
        JLabel label = new JLabel(text);
        styleCaption(label);
        return label;
    }

    private static void styleCaption(JComponent caption) {
        Font font = caption.getFont();
        caption.setFont(font.deriveFont(Font.PLAIN, font.getSize2D() + 1));
        caption.putClientProperty("FlatLaf.style", MUTED);
    }

    private JButton link(String label, String url) {
        return link(label, url, Feather.EXTERNAL_LINK);
    }

    private JButton link(String label, String url, Feather glyph) {
        JButton button = new JButton(label);
        button.putClientProperty("JButton.buttonType", "toolBarButton");
        button.setHorizontalTextPosition(SwingConstants.LEADING);
        button.setIcon(Icons.themed(glyph, button));
        button.setIconTextGap(6);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setToolTipText(url);
        button.addActionListener(event -> {
            try {
                Desktop.getDesktop().browse(URI.create(url));
            } catch (IOException | UnsupportedOperationException | SecurityException e) {
                logging.logToError("Could not open " + url, e);
            }
        });
        return button;
    }
}
