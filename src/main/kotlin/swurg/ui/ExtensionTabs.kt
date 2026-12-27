package swurg.ui

import burp.api.montoya.MontoyaApi
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import org.kordamp.ikonli.swing.FontIcon
import swurg.EXTENSION_NAME
import swurg.openapi.DocumentSource
import swurg.parameters.ParameterReplacements
import swurg.parameters.ParametersPanel
import swurg.parser.ParserPanel
import swurg.ui.components.SvgImage
import java.awt.Color
import java.awt.Dimension
import java.awt.Font
import java.awt.Insets
import javax.swing.Box
import javax.swing.JLabel
import javax.swing.JSeparator
import javax.swing.JTabbedPane
import javax.swing.SwingConstants
import javax.swing.border.EmptyBorder

private val accent = Color(0xf57534)

internal class ExtensionTabs(
    api: MontoyaApi,
    lifetime: Job,
    replacements: ParameterReplacements,
) : JTabbedPane() {
    private val parser: ParserPanel

    init {
        val parameters = ParametersPanel(api.userInterface().swingUtils(), replacements)
        parser =
            ParserPanel(api, lifetime) { requests, source ->
                parameters.updateRequests(requests, source)
                val hint = if (source == DocumentSource.EXAMPLE) "Example edits do not affect live requests" else null
                setToolTipTextAt(indexOfComponent(parameters), hint)
            }

        // Scope all look-and-feel customisation to this pane.
        putClientProperty("JTabbedPane.leadingComponent", brand())
        putClientProperty("JTabbedPane.tabHeight", 50)
        putClientProperty("JTabbedPane.tabInsets", Insets(0, 18, 0, 18))
        putClientProperty(
            "FlatLaf.style",
            "textIconGap: 8; tabSelectionHeight: 3; underlineColor: #f57534; inactiveUnderlineColor: #f57534",
        )
        font = font.deriveFont(Font.BOLD, font.size2D + 1)
        addTab("Parser", FontIcon.of(Feather.GRID, 16), parser)
        addTab("Parameters", FontIcon.of(Feather.SLIDERS, 16), parameters)
        addTab("About", FontIcon.of(Feather.INFO, 16), AboutPanel(api.logging()))
        addChangeListener { updateIconColors() }
        addPropertyChangeListener("foreground") { updateIconColors() }
        updateIconColors()
    }

    fun loadResources(resources: List<String>) = parser.loadResources(resources)

    private fun brand() =
        Box.createHorizontalBox().apply {
            border = EmptyBorder(0, 18, 0, 12)
            add(SvgImage("/images/logo.svg", 28))
            add(Box.createHorizontalStrut(10))
            add(JLabel(EXTENSION_NAME).apply { font = font.deriveFont(Font.BOLD, font.size2D + 4) })
            add(Box.createHorizontalStrut(18))
            val divider =
                JSeparator(SwingConstants.VERTICAL).apply {
                    preferredSize = Dimension(preferredSize.width, 22)
                    maximumSize = preferredSize
                }
            add(divider)
        }

    private fun updateIconColors() {
        val normal = foreground ?: return
        for (index in 0 until tabCount) {
            (getIconAt(index) as? FontIcon)?.iconColor = if (index == selectedIndex) accent else normal
        }
    }
}
