package swurg.gui.views;

import static burp.MyBurpExtension.EXTENSION;
import static burp.MyBurpExtension.VERSION;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import com.github.weisj.jsvg.SVGDocument;
import com.github.weisj.jsvg.parser.SVGLoader;
import com.github.weisj.jsvg.view.ViewBox;
import java.awt.BorderLayout;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.io.IOException;
import java.net.URI;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.border.EmptyBorder;
import swurg.gui.components.StatusPanel;
import swurg.utilities.HtmlResourceLoader;

public final class AboutPanel extends JPanel {
    private static final int INSET = 16;

    private final Logging logging;

    public AboutPanel(MontoyaApi montoyaApi) {
        super(new BorderLayout(0, INSET));
        logging = montoyaApi.logging();
        setBorder(new EmptyBorder(INSET, INSET, 0, INSET));

        JScrollPane content = new JScrollPane(HtmlResourceLoader.createEditorPane("about.html", VERSION, EXTENSION));
        content.setBorder(null);

        JPanel links = new JPanel(new GridLayout(2, 2, 8, 8));
        links.add(link("Contact Aegis Cyber", "https://www.aegiscyber.co.uk"));
        links.add(link("Open project on GitHub", "https://github.com/aress31/openapi-parser"));
        links.add(link("Connect on LinkedIn", "https://www.linkedin.com/in/alexandre-teyar"));
        links.add(link("Follow Alexandre on GitHub", "https://github.com/aress31"));

        Box footer = Box.createVerticalBox();
        footer.add(links);
        footer.add(new StatusPanel());

        add(logo(), BorderLayout.NORTH);
        add(content, BorderLayout.CENTER);
        add(footer, BorderLayout.SOUTH);
    }

    private static JComponent logo() {
        SVGDocument logo = new SVGLoader().load(AboutPanel.class.getResource("/images/logo.svg"));
        if (logo == null) return new JLabel("OpenAPI", JLabel.CENTER);
        JComponent image = new JComponent() {
            @Override
            protected void paintComponent(Graphics graphics) {
                Graphics2D g = (Graphics2D) graphics.create();
                try {
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    logo.render(this, g, new ViewBox(getWidth(), getHeight()));
                } finally {
                    g.dispose();
                }
            }
        };
        image.setPreferredSize(new Dimension(320, 96));
        return image;
    }

    private JButton link(String label, String url) {
        JButton button = new JButton(label);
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
