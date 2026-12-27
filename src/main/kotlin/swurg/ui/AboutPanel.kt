package swurg.ui

import burp.api.montoya.logging.Logging
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.EXTENSION_VERSION
import swurg.ui.components.SvgImage
import swurg.ui.components.themedIcon
import java.awt.BorderLayout
import java.awt.Cursor
import java.awt.Desktop
import java.awt.Dimension
import java.awt.Font
import java.awt.GridBagLayout
import java.awt.GridLayout
import java.io.IOException
import java.net.URI
import java.time.Year
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSeparator
import javax.swing.JTextArea
import javax.swing.SwingConstants
import javax.swing.border.EmptyBorder

private const val REPOSITORY = "https://github.com/aress31/openapi-parser"
private const val STORE = "https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c"

internal class AboutPanel(
    private val logging: Logging,
) : JPanel(BorderLayout()) {
    init {
        val column =
            object : Box(BoxLayout.Y_AXIS) {
                override fun getPreferredSize(): Dimension =
                    super.getPreferredSize().apply {
                        width = maxOf(width, minOf(800, this@AboutPanel.width - 64))
                    }
            }
        with(column) {
            add(header())
            add(Box.createVerticalStrut(14))
            add(heading("Project resources"))
            add(Box.createVerticalStrut(9))
            add(resources())
            add(Box.createVerticalStrut(22))
            add(heading("Developer"))
            add(Box.createVerticalStrut(9))
            add(developer())
            add(Box.createVerticalStrut(14))
            add(footer())
            components.filterIsInstance<JComponent>().forEach { it.alignmentX = LEFT_ALIGNMENT }
        }
        val page =
            JPanel(GridBagLayout()).apply {
                border = EmptyBorder(24, 20, 24, 20)
                add(column)
            }
        add(
            JScrollPane(page).apply {
                border = null
                verticalScrollBar.unitIncrement = 16
            },
        )
    }

    private fun header(): Box {
        val version =
            JLabel("v$EXTENSION_VERSION").apply {
                font = Font(Font.MONOSPACED, Font.PLAIN, font.size)
                putClientProperty("FlatLaf.style", "border: 3,7,3,7,#818b9b60,1,8")
            }
        val title =
            Box.createHorizontalBox().apply {
                add(heading(EXTENSION_NAME, 15))
                add(Box.createHorizontalStrut(12))
                add(version)
                add(Box.createHorizontalGlue())
            }
        val description =
            JTextArea(
                "Inspect requests from Swagger 2.0 and OpenAPI 3.0.x or 3.1.x documents in Burp Suite.",
                2,
                0,
            ).apply {
                lineWrap = true
                wrapStyleWord = true
                isEditable = false
                isFocusable = false
                isOpaque = false
                border = null
                styleCaption()
            }
        val identity =
            JPanel(BorderLayout(0, 8)).apply {
                isOpaque = false
                add(title, BorderLayout.NORTH)
                add(description)
                maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
            }
        return Box.createHorizontalBox().apply {
            add(SvgImage("/images/logo.svg", 68))
            add(Box.createHorizontalStrut(20))
            add(identity)
        }
    }

    private fun resources() =
        card(BoxLayout.Y_AXIS, "1,1,1,1").apply {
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
        return link(title, url, glyph).apply {
            horizontalTextPosition = SwingConstants.TRAILING
            horizontalAlignment = SwingConstants.LEADING
            iconTextGap = 14
            font = font.deriveFont(Font.BOLD, font.size2D + 1)
            border = EmptyBorder(18, 20, 18, 20)
            maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
            alignmentX = CENTER_ALIGNMENT
            layout = BorderLayout()
            add(target, BorderLayout.LINE_END)
        }
    }

    private fun developer() =
        card(BoxLayout.X_AXIS, "18,20,18,14").apply {
            add(SvgImage("/images/aegis-cyber-icon.svg", 44))
            add(Box.createHorizontalStrut(16))
            add(
                JPanel(GridLayout(2, 1, 0, 3)).apply {
                    isOpaque = false
                    add(heading("Alexandre Teyar", 2))
                    add(caption("Aegis Cyber"))
                },
            )
            add(Box.createHorizontalGlue())
            add(link("Website", "https://www.aegiscyber.co.uk/"))
            add(link("GitHub", "https://github.com/aress31"))
            add(link("LinkedIn", "https://www.linkedin.com/in/alexandre-teyar/"))
        }

    private fun footer() =
        Box.createHorizontalBox().apply {
            add(caption("© 2016–${Year.now()} Alexandre Teyar, Aegis Cyber"))
            add(Box.createHorizontalGlue())
            add(link("Apache License 2.0", "$REPOSITORY/blob/main/LICENSE"))
        }

    private fun card(
        axis: Int,
        padding: String,
    ) = JPanel().apply {
        layout = BoxLayout(this, axis)
        putClientProperty("FlatLaf.style", "background: \$Table.background; arc: 12; border: $padding,#818b9b50,1,12")
    }

    private fun heading(
        text: String,
        increase: Int = 1,
    ) = JLabel(text).apply {
        font = font.deriveFont(Font.BOLD, font.size2D + increase)
    }

    private fun caption(text: String) = JLabel(text).apply { styleCaption() }

    private fun JComponent.styleCaption() {
        font = font.deriveFont(Font.PLAIN, font.size2D + 1)
        putClientProperty("FlatLaf.style", "[light]foreground: #536073; [dark]foreground: #b4bdca")
    }

    private fun link(
        label: String,
        url: String,
        glyph: Feather = Feather.EXTERNAL_LINK,
    ) = JButton(label).apply {
        putClientProperty("JButton.buttonType", "toolBarButton")
        horizontalTextPosition = SwingConstants.LEADING
        icon = themedIcon(glyph)
        iconTextGap = 6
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
}
