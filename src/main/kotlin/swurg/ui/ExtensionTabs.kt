package swurg.ui

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.FlatClientProperties.TABBED_PANE_LEADING_COMPONENT
import kotlinx.coroutines.Job
import org.kordamp.ikonli.feather.Feather
import org.kordamp.ikonli.swing.FontIcon
import swurg.EXTENSION_NAME
import swurg.openapi.DocumentSource
import swurg.parameters.ParameterReplacements
import swurg.parameters.ParametersPanel
import swurg.parser.ParserPanel
import swurg.ui.components.ICON_SIZE
import swurg.ui.components.Styles
import swurg.ui.components.SvgImage
import swurg.ui.components.styled
import java.awt.Color
import java.awt.Dimension
import java.awt.GridBagLayout
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.JTabbedPane
import javax.swing.SwingConstants

private val accent = Color.decode(Styles.ACCENT)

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

        styled(Styles.TABS)
        putClientProperty(TABBED_PANE_LEADING_COMPONENT, brand())
        addTab("Parser", FontIcon.of(Feather.GRID, ICON_SIZE), parser)
        addTab("Parameters", FontIcon.of(Feather.SLIDERS, ICON_SIZE), parameters)
        addTab("About", FontIcon.of(Feather.INFO, ICON_SIZE), AboutPanel(api.logging()))
        addChangeListener { updateIconColors() }
        addPropertyChangeListener("foreground") { updateIconColors() }
        updateIconColors()
    }

    fun loadResources(resources: List<String>) = parser.loadResources(resources)

    private fun brand() =
        JPanel(GridBagLayout()).styled(Styles.BRAND_BAR).apply {
            add(SvgImage("/images/logo.svg", 28))
            add(JLabel(EXTENSION_NAME).styled(Styles.BRAND))
            add(JSeparator(SwingConstants.VERTICAL).apply { preferredSize = Dimension(preferredSize.width, 22) })
        }

    private fun updateIconColors() {
        val normal = foreground ?: return
        for (index in 0 until tabCount) {
            (getIconAt(index) as? FontIcon)?.iconColor = if (index == selectedIndex) accent else normal
        }
    }
}
