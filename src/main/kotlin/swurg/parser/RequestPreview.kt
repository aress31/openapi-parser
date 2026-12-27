package swurg.parser

import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.editor.EditorOptions
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.parameters.ParameterPreview
import swurg.ui.components.toolbarButton
import swurg.ui.tables.styledScrollPane
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.themedIcon
import javax.swing.JPanel
import javax.swing.SwingConstants

internal class RequestPreview(
    ui: UserInterface,
    showParameters: (ParsedRequest) -> Unit,
) : FlatTabbedPane() {
    private val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val parameters = ParameterPreview()
    private val openParameters =
        toolbarButton(Feather.ARROW_RIGHT, "Show this request's parameters and replacement rules", "Open in Parameters") {
            entry?.let(showParameters)
        }.apply {
            horizontalTextPosition = SwingConstants.LEADING
        }

    var entry: ParsedRequest?
        get() = parameters.entry
        set(value) {
            parameters.entry = value
            viewer.setRequest(value?.request)
            val available = parameters.rowCount > 0
            if (!available) selectedIndex = 0
            setTitleAt(1, "Parameters (${parameters.rowCount})")
            setEnabledAt(1, available)
            openParameters.isEnabled = available
        }

    init {
        style = Styles.REQUEST_TABS
        tabHeight = 36
        addTab("Request", themedIcon(Feather.CODE), viewer.uiComponent())
        addTab("Parameters", themedIcon(Feather.SLIDERS), parameters.styledScrollPane())
        setDisabledIconAt(1, disabledIconFor(Feather.SLIDERS))
        trailingComponent = JPanel(MigLayout("insets 0 0 0 ${Styles.SIDE_INSET}, align right center")).apply { add(openParameters) }
        entry = null
    }
}
