package swurg.parser

import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.editor.EditorOptions
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import com.formdev.flatlaf.extras.components.FlatTable
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import swurg.ui.tables.ParameterColumn
import swurg.ui.tables.ParameterTypeRenderer
import swurg.ui.tables.plainTextRenderer
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.SwingConstants
import javax.swing.UIManager
import javax.swing.table.DefaultTableModel

internal class RequestPreview(
    ui: UserInterface,
    showParameters: (ParsedRequest) -> Unit,
) : FlatTabbedPane() {
    private val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val parameters = DefaultTableModel(ParameterColumn.titles, 0)
    private val openParameters =
        toolbarButton(Feather.ARROW_RIGHT, "Show this request's parameters and replacement rules", "Open in Parameters") {
            entry?.let(showParameters)
        }.apply {
            horizontalTextPosition = SwingConstants.LEADING
            disabledIcon = themedIcon(Feather.ARROW_RIGHT) { UIManager.getColor("Button.disabledText") }
        }

    var entry: ParsedRequest? = null
        set(value) {
            field = value
            viewer.setRequest(value?.request)
            parameters.rowCount = 0
            value?.parameters?.forEach { parameter ->
                val types = value.types[parameter]
                parameters.addRow(ParameterColumn.entries.map { it.value(parameter, types) }.toTypedArray())
            }
            val available = parameters.rowCount > 0
            if (!available) selectedIndex = 0
            setTitleAt(1, "Parameters (${parameters.rowCount})")
            setEnabledAt(1, available)
            openParameters.isEnabled = available
        }

    init {
        val preview =
            FlatTable().apply {
                style = Styles.TABLE
                tableHeader.styled(Styles.HEADER)
                model = parameters
                getColumn(ParameterColumn.TYPE.title).cellRenderer = ParameterTypeRenderer()
                setDefaultEditor(Any::class.java, null)
                setDefaultRenderer(Any::class.java, plainTextRenderer())
            }
        style = Styles.REQUEST_TABS
        tabHeight = 36
        addTab("Request", themedIcon(Feather.CODE), viewer.uiComponent())
        addTab("Parameters", themedIcon(Feather.SLIDERS), JScrollPane(preview).styled(Styles.SCROLL))
        trailingComponent = JPanel(MigLayout("insets 0 0 0 10, align right center")).apply { add(openParameters) }
        entry = null
    }
}
