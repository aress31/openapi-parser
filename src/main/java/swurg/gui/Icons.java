package swurg.gui;

import javax.swing.Icon;
import javax.swing.JComponent;
import org.kordamp.ikonli.Ikon;
import org.kordamp.ikonli.swing.FontIcon;

final class Icons {
    static Icon themed(Ikon glyph, JComponent owner) {
        var icon = FontIcon.of(glyph, 16, owner.getForeground());
        owner.addPropertyChangeListener("foreground", event -> icon.setIconColor(owner.getForeground()));
        return icon;
    }

    private Icons() {}
}
