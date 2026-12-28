package swurg.ui

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import kotlinx.coroutines.Job
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.parameters.ParametersPanel
import swurg.parameters.replacement.ParameterReplacements
import swurg.parser.ParserPanel
import swurg.parser.document.DocumentSource
import swurg.ui.components.SvgImage
import swurg.ui.theme.Styles
import swurg.ui.theme.Styles.CONTROL_GAP
import swurg.ui.theme.Styles.SIDE_INSET
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.awt.Insets
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.SwingConstants

internal class ExtensionTabs(
    api: MontoyaApi,
    lifetime: Job,
    replacements: ParameterReplacements,
) : FlatTabbedPane() {
    private val parser: ParserPanel

    init {
        val parameters = ParametersPanel(api.userInterface().swingUtils(), api.logging(), replacements, ::showParser)
        parser =
            ParserPanel(
                api,
                lifetime,
                showParameters = { request ->
                    parameters.showParametersFor(request)
                    selectedComponent = parameters
                },
                onRequestsChanged = { requests ->
                    replacements.reset(requests)
                    parameters.updateRequests(requests)
                },
            )

        style = Styles.TABS
        tabLayoutPolicy = SCROLL_TAB_LAYOUT
        tabHeight = 48
        tabInsets = Insets(0, SIDE_INSET, 0, SIDE_INSET)
        leadingComponent = brand()
        addTab("Parser", Feather.GRID, parser)
        addTab("Parameters", Feather.SLIDERS, parameters)
        addTab("About", Feather.INFO, AboutPanel(api.logging()))
    }

    fun loadResources(resources: List<DocumentSource>) = parser.loadResources(resources)

    private fun showParser() {
        selectedComponent = parser
    }

    private fun addTab(
        title: String,
        glyph: Feather,
        page: JPanel,
    ) {
        fun tint() = if (selectedComponent === page) Styles.accent else foreground
        val icon = themedIcon(glyph, ::tint)
        addChangeListener { tint()?.let(icon::setIconColor) }
        addTab(title, icon, page)
    }

    private fun brand() =
        JPanel(MigLayout("insets 0 $SIDE_INSET 0 12, aligny center", "[]$CONTROL_GAP[]$SIDE_INSET[]")).apply {
            add(SvgImage("/images/logo.svg", 28))
            add(JLabel(EXTENSION_NAME).styled(Styles.BRAND))
            add(JSeparator(SwingConstants.VERTICAL), "h 22!")
        }
}
