package swurg.utilities;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import javax.swing.JEditorPane;

public final class HtmlResourceLoader {
    public static JEditorPane createEditorPane(String resourceName, Object... values) {
        try (var stream = HtmlResourceLoader.class.getResourceAsStream("/" + resourceName)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + resourceName);
            String html = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            if (values.length > 0) html = MessageFormat.format(html, values);
            JEditorPane pane = new JEditorPane("text/html", html);
            pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
            pane.setEditable(false);
            pane.setCaretPosition(0);
            return pane;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + resourceName, e);
        }
    }

    private HtmlResourceLoader() {}
}
