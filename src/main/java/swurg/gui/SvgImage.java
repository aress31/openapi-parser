package swurg.gui;

import com.github.weisj.jsvg.SVGDocument;
import com.github.weisj.jsvg.parser.SVGLoader;
import com.github.weisj.jsvg.view.ViewBox;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JLabel;

final class SvgImage extends JLabel {
    private final SVGDocument document;

    SvgImage(String path, int width, int height, String fallback) {
        super("", CENTER);
        document = new SVGLoader().load(SvgImage.class.getResource(path));
        if (document == null) setText(fallback);
        setPreferredSize(new Dimension(width, height));
        setMinimumSize(getPreferredSize());
        setMaximumSize(getPreferredSize());
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        if (document == null) {
            super.paintComponent(graphics);
            return;
        }
        Graphics2D g = (Graphics2D) graphics.create();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            document.render(this, g, new ViewBox(getWidth(), getHeight()));
        } finally {
            g.dispose();
        }
    }
}
