package swurg.gui;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import javax.swing.JEditorPane;

final class HtmlResourceLoader {
    static JEditorPane createEditorPane(String resourceName) {
        try (var stream = HtmlResourceLoader.class.getResourceAsStream("/" + resourceName)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + resourceName);
            String html = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            JEditorPane pane = new JEditorPane();
            // Burp can disable HTML again when applying its theme to the bundled help.
            pane.putClientProperty("html.disable", null);
            pane.addPropertyChangeListener("html.disable", event -> {
                if (Boolean.TRUE.equals(event.getNewValue())) pane.putClientProperty("html.disable", null);
            });
            pane.setContentType("text/html");
            pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
            pane.setEditable(false);
            pane.setText(html);
            pane.setCaretPosition(0);
            return pane;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + resourceName, e);
        }
    }

    private HtmlResourceLoader() {}
}
