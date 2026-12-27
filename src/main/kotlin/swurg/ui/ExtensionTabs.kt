package swurg.ui

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import kotlinx.coroutines.Job
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.openapi.DocumentSource
import swurg.parameters.ParameterReplacements
import swurg.parameters.ParametersPanel
import swurg.parser.ParserPanel
import swurg.ui.components.Styles
import swurg.ui.components.SvgImage
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import java.awt.Color
import java.awt.Insets
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.SwingConstants

private val accent = Color.decode(Styles.ACCENT)

internal class ExtensionTabs(
    api: MontoyaApi,
    lifetime: Job,
    replacements: ParameterReplacements,
) : FlatTabbedPane() {
    private val parser: ParserPanel

    init {
        val parameters = ParametersPanel(api.userInterface().swingUtils(), replacements)
        parser =
            ParserPanel(api, lifetime) { requests, source ->
                parameters.updateRequests(requests, source)
                val hint = if (source == DocumentSource.EXAMPLE) "Example edits do not affect live requests" else null
                setToolTipTextAt(indexOfComponent(parameters), hint)
            }

        style = Styles.TABS
        tabLayoutPolicy = SCROLL_TAB_LAYOUT
        tabHeight = 48
        tabInsets = Insets(0, 16, 0, 16)
        leadingComponent = brand()
        addTab("Parser", Feather.GRID, parser)
        addTab("Parameters", Feather.SLIDERS, parameters)
        addTab("About", Feather.INFO, AboutPanel(api.logging()))
    }

    fun loadResources(resources: List<String>) = parser.loadResources(resources)

    private fun addTab(
        title: String,
        glyph: Feather,
        page: JPanel,
    ) {
        fun tint() = if (selectedComponent === page) accent else foreground
        val icon = themedIcon(glyph, ::tint)
        addChangeListener { tint()?.let(icon::setIconColor) }
        addTab(title, icon, page)
    }

    private fun brand() =
        JPanel(MigLayout("insets 0 18 0 12, aligny center", "[]10[]18[]")).apply {
            add(SvgImage("/images/logo.svg", 28))
            add(JLabel(EXTENSION_NAME).styled(Styles.BRAND))
            add(JSeparator(SwingConstants.VERTICAL), "h 22!")
        }
}
