package swurg.ui.components

import com.github.weisj.jsvg.parser.SVGLoader
import com.github.weisj.jsvg.view.ViewBox
import swurg.ui.theme.scaled
import java.awt.Dimension
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.RenderingHints
import javax.swing.JLabel

// FlatSVGIcon registers a global UIManager listener that can retain the extension's class loader after unload.
internal class SvgImage(
    path: String,
    private val imageWidth: Int,
    private val imageHeight: Int = imageWidth,
) : JLabel() {
    private val document = SVGLoader().load(SvgImage::class.java.getResource(path))

    override fun getPreferredSize() = Dimension(scaled(imageWidth), scaled(imageHeight))

    override fun paintComponent(graphics: Graphics) {
        val image = document ?: return super.paintComponent(graphics)
        val g = graphics.create() as Graphics2D
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)
            image.render(this, g, ViewBox(width.toFloat(), height.toFloat()))
        } finally {
            g.dispose()
        }
    }
}
