package swurg.parser

import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.editor.EditorOptions
import com.formdev.flatlaf.extras.components.FlatTabbedPane
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.ui.components.toolbarButton
import swurg.ui.tables.ParameterColumn
import swurg.ui.tables.ParameterTypeRenderer
import swurg.ui.tables.styledScrollPane
import swurg.ui.theme.Styles
import swurg.ui.theme.disabledIconFor
import swurg.ui.theme.themedIcon
import javax.swing.JPanel
import javax.swing.JTable
import javax.swing.SwingConstants
import javax.swing.table.AbstractTableModel

internal class RequestPreview(
    ui: UserInterface,
    showParameters: (ParsedRequest) -> Unit,
) : FlatTabbedPane() {
    private val viewer = ui.createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val parameters = PreviewParametersModel()
    private val openParameters =
        toolbarButton(Feather.ARROW_RIGHT, "Show this request's parameters and replacement rules", "Open in Parameters") {
            entry?.let(showParameters)
        }.apply {
            horizontalTextPosition = SwingConstants.LEADING
        }

    var entry: ParsedRequest? = null
        set(value) {
            field = value
            viewer.setRequest(value?.request)
            parameters.fireTableDataChanged()
            val available = parameters.rowCount > 0
            if (!available) selectedIndex = 0
            setTitleAt(1, "Parameters (${parameters.rowCount})")
            setEnabledAt(1, available)
            openParameters.isEnabled = available
        }

    init {
        val preview =
            JTable(parameters).apply {
                getColumn(ParameterColumn.TYPE.title).cellRenderer = ParameterTypeRenderer()
            }
        style = Styles.REQUEST_TABS
        tabHeight = 36
        addTab("Request", themedIcon(Feather.CODE), viewer.uiComponent())
        addTab("Parameters", themedIcon(Feather.SLIDERS), preview.styledScrollPane())
        setDisabledIconAt(1, disabledIconFor(Feather.SLIDERS))
        trailingComponent = JPanel(MigLayout("insets 0 0 0 ${Styles.SIDE_INSET}, align right center")).apply { add(openParameters) }
        entry = null
    }

    private inner class PreviewParametersModel : AbstractTableModel() {
        override fun getRowCount() = entry?.parameters?.size ?: 0

        override fun getColumnCount() = ParameterColumn.entries.size

        override fun getColumnName(column: Int) = ParameterColumn.entries[column].title

        override fun getColumnClass(columnIndex: Int) = String::class.java

        override fun getValueAt(
            rowIndex: Int,
            columnIndex: Int,
        ): String {
            val request = checkNotNull(entry)
            val parameter = request.parameters[rowIndex]
            return ParameterColumn.entries[columnIndex].value(parameter) { request.types[parameter] }
        }
    }
}
