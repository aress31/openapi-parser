package swurg.ui

import burp.api.montoya.logging.Logging
import com.formdev.flatlaf.extras.components.FlatButton
import com.formdev.flatlaf.extras.components.FlatButton.ButtonType
import com.formdev.flatlaf.extras.components.FlatLabel
import com.formdev.flatlaf.extras.components.FlatLabel.LabelType
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.EXTENSION_VERSION
import swurg.ui.components.SvgImage
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.awt.BorderLayout
import java.awt.Cursor
import java.awt.Desktop
import java.io.IOException
import java.net.URI
import java.time.Year
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSeparator
import javax.swing.JTextArea
import javax.swing.SwingConstants

private const val REPOSITORY = "https://github.com/aress31/openapi-parser"
private const val STORE = "https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c"

private const val FRAMELESS = "border: 0,0,0,0"
private const val CAPTION = "font: +1; ${Styles.MUTED}"
private const val CARD = "background: \$Table.background; arc: 12"
private const val RESOURCES = "$CARD; border: 1,1,1,1,\$Component.borderColor,1,12"
private const val DEVELOPER = "$CARD; border: 18,20,18,14,\$Component.borderColor,1,12"
private const val LINK = "arc: 8; iconTextGap: 6"
private const val RESOURCE_LINK = "arc: 8; iconTextGap: 14; font: bold +1; toolbar.margin: 16,18,16,18; toolbar.spacingInsets: 0,0,0,0"

internal class AboutPanel(
    private val logging: Logging,
) : JPanel(BorderLayout()) {
    init {
        val page =
            JPanel(MigLayout("insets 24 20 24 20, wrap 1, gap 0, align center center, novisualpadding", "[grow,fill,::800]")).apply {
                // Let the column set the width even after the text area has been laid out.
                add(header(), "w 0:0")
                add(heading("Project resources"), "gaptop 14")
                add(resources(), "gaptop 9")
                add(heading("Developer"), "gaptop 22")
                add(developer(), "gaptop 9")
                add(caption("© 2016\u2013${Year.now()} Alexandre Teyar, Aegis Cyber"), "split 2, gaptop 14")
                add(link("Apache License 2.0", "$REPOSITORY/blob/main/LICENSE"), "gapleft push, gaptop 14")
            }
        add(JScrollPane(page).styled(FRAMELESS).apply { verticalScrollBar.unitIncrement = 16 })
    }

    private fun header() =
        JPanel(MigLayout("insets 0, fillx, gapy 8", "[]20[]12[grow]")).apply {
            add(SvgImage("/images/logo.svg", 68), "spany 2")
            add(heading(EXTENSION_NAME, LabelType.h1))
            val version =
                FlatLabel().apply {
                    text = "v$EXTENSION_VERSION"
                    labelType = LabelType.monospaced
                    style = Styles.VERSION
                }
            add(version, "wrap")
            val description =
                JTextArea().styled("$CAPTION; $FRAMELESS").apply {
                    text = "Inspect requests from Swagger 2.0 and OpenAPI 3.0.x or 3.1.x documents in Burp Suite."
                    lineWrap = true
                    wrapStyleWord = true
                    isEditable = false
                    isFocusable = false
                    isOpaque = false
                }
            add(description, "span 2, growx, wmin 0")
        }

    private fun resources() =
        JPanel(MigLayout("insets 0, gap 0, wrap 1, novisualpadding", "[grow,fill,0:0]")).styled(RESOURCES).apply {
            add(resource("GitHub repository", Feather.GITHUB, "aress31/openapi-parser", REPOSITORY))
            add(JSeparator())
            add(resource("BApp Store", Feather.PACKAGE, "PortSwigger", STORE))
            add(JSeparator())
            add(resource("Questions and feedback", Feather.MESSAGE_SQUARE, "GitHub Discussions", "$REPOSITORY/discussions"))
            add(JSeparator())
            add(resource("Report an issue", Feather.ALERT_CIRCLE, "GitHub Issues", "$REPOSITORY/issues/new/choose"))
        }

    private fun resource(
        title: String,
        glyph: Feather,
        destination: String,
        url: String,
    ): JButton {
        val target =
            caption(destination).apply {
                icon = themedIcon(Feather.EXTERNAL_LINK)
                horizontalTextPosition = SwingConstants.LEADING
                iconTextGap = 14
            }
        return link(title, url, glyph, RESOURCE_LINK).apply {
            horizontalTextPosition = SwingConstants.TRAILING
            horizontalAlignment = SwingConstants.LEADING
            layout = BorderLayout()
            add(target, BorderLayout.LINE_END)
        }
    }

    private fun developer() =
        JPanel(MigLayout("insets 0, gap 0 3, fillx, novisualpadding", "[]16[grow][][][]")).styled(DEVELOPER).apply {
            add(SvgImage("/images/aegis-cyber-icon.svg", 44))
            add(heading("Alexandre Teyar"), "split 2, flowy")
            add(caption("Aegis Cyber"))
            add(link("Website", "https://www.aegiscyber.co.uk/"))
            add(link("GitHub", "https://github.com/aress31"))
            add(link("LinkedIn", "https://www.linkedin.com/in/alexandre-teyar/"))
        }

    private fun link(
        label: String,
        url: String,
        glyph: Feather = Feather.EXTERNAL_LINK,
        style: String = LINK,
    ) = FlatButton().apply {
        text = label
        buttonType = ButtonType.toolBarButton
        this.style = style
        horizontalTextPosition = SwingConstants.LEADING
        icon = themedIcon(glyph)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        toolTipText = url
        addActionListener {
            try {
                Desktop.getDesktop().browse(URI.create(url))
            } catch (e: Exception) {
                if (e !is IOException && e !is UnsupportedOperationException && e !is SecurityException) throw e
                logging.logToError("Could not open $url", e)
            }
        }
    }

    private fun heading(
        title: String,
        type: LabelType = LabelType.h3,
    ) = FlatLabel().apply {
        text = title
        labelType = type
    }

    private fun caption(text: String) = JLabel(text).styled(CAPTION)
}
