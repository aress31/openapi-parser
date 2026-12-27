package swurg.parser

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.editor.EditorOptions
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import com.formdev.flatlaf.extras.components.FlatTable
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import swurg.ui.tables.plainTextRenderer
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.table.DefaultTableModel

internal class RequestPreview(
    ui: UserInterface,
    editValues: (HttpRequest) -> Unit,
) : FlatTabbedPane() {
    private val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val parameters = DefaultTableModel(arrayOf("Parameter", "Type", "Parsed Value"), 0)
    private val edit =
        toolbarButton(Feather.EDIT_3, "Edit this request's parameters", "Edit values") {
            request?.let(editValues)
        }

    var request: HttpRequest? = null
        set(value) {
            field = value
            viewer.setRequest(value)
            parameters.rowCount = 0
            value?.parameters()?.forEach { parameters.addRow(arrayOf(it.name(), it.type().toString(), it.value())) }
            val available = parameters.rowCount > 0
            if (!available) selectedIndex = 0
            setTitleAt(1, "Parameters (${parameters.rowCount})")
            setEnabledAt(1, available)
            edit.isEnabled = available
        }

    init {
        val preview =
            FlatTable().apply {
                style = Styles.TABLE
                tableHeader.styled(Styles.HEADER)
                model = parameters
                setDefaultEditor(Any::class.java, null)
                setDefaultRenderer(Any::class.java, plainTextRenderer())
            }
        style = Styles.REQUEST_TABS
        tabHeight = 36
        addTab("Request", themedIcon(Feather.CODE), viewer.uiComponent())
        addTab("Parameters", themedIcon(Feather.SLIDERS), JScrollPane(preview).styled(Styles.SCROLL))
        trailingComponent = JPanel(MigLayout("insets 0 0 0 10, align right center")).apply { add(edit) }
        request = null
    }
}
