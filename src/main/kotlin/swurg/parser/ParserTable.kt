package swurg.parser

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.FlatIconColors
import com.formdev.flatlaf.extras.components.FlatComboBox
import swurg.ui.components.Styles
import swurg.ui.components.scaled
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.TablePanel
import javax.swing.DefaultComboBoxModel
import javax.swing.SwingConstants
import javax.swing.table.DefaultTableCellRenderer

private const val ALL_METHODS = "All methods"

internal fun parserTable(
    api: MontoyaApi,
    model: ParserTableModel,
    clearLog: () -> Unit,
): TablePanel<ParserTableModel> {
    val panel = TablePanel(model, api.userInterface().swingUtils(), "operation") { ParserContextMenu(api, it, clearLog) }
    val table = panel.table
    // Keep the exported column order independent of the workspace layout.
    table.moveColumn(table.columnModel.getColumnIndex("Method"), 1)
    table.moveColumn(table.columnModel.getColumnIndex("Description"), table.columnModel.getColumnIndex("Parameters"))
    val method = table.getColumn("Method")
    method.cellRenderer = AccentRenderer(::methodColor).apply { horizontalAlignment = SwingConstants.CENTER }
    method.minWidth = scaled(86)
    method.maxWidth = scaled(116)
    table.getColumn("Path").cellRenderer = PathRenderer()
    table.getColumn("Path").preferredWidth = scaled(250)
    table.getColumn("Description").preferredWidth = scaled(230)
    table.getColumn("Parameters").preferredWidth = scaled(170)

    // Hide redundant columns only in the view. Filters and CSV still see the complete request.
    val scheme = table.getColumn("Scheme")
    val server = table.getColumn("Server")
    scheme.maxWidth = scaled(96)
    server.preferredWidth = scaled(180)
    val methods =
        FlatComboBox<String>().apply {
            style = Styles.METHOD_FILTER
            accessibleContext.accessibleName = "Filter by HTTP method"
            addActionListener {
                val selected = selectedItem
                if (selected == ALL_METHODS) {
                    panel.filters.restrictTo(null)
                } else {
                    panel.filters.restrictTo { model.requestAt(it).method() == selected }
                }
            }
        }
    panel.filters.add(methods)

    fun refresh() {
        val multiple = model.servers.size > 1
        val visible = table.convertColumnIndexToView(server.modelIndex) >= 0
        if (multiple && !visible) {
            table.addColumn(scheme)
            table.addColumn(server)
            table.moveColumn(table.columnCount - 2, 2)
            table.moveColumn(table.columnCount - 1, 3)
        } else if (!multiple && visible) {
            table.removeColumn(scheme)
            table.removeColumn(server)
        }
        val selection = methods.selectedItem
        val available = model.methods
        methods.model =
            DefaultComboBoxModel((listOf(ALL_METHODS) + available).toTypedArray()).apply {
                if (selection is String && selection in available) selectedItem = selection
            }
        if (methods.selectedItem != selection) panel.filters.restrictTo(null)
    }
    model.onRowsChanged(::refresh)
    refresh()
    return panel
}

private fun methodColor(method: String) =
    when (method) {
        "GET" -> FlatIconColors.ACTIONS_GREEN
        "POST" -> FlatIconColors.ACTIONS_BLUE
        "PUT" -> FlatIconColors.ACTIONS_YELLOW
        "PATCH" -> FlatIconColors.OBJECTS_PURPLE
        "DELETE" -> FlatIconColors.ACTIONS_RED
        else -> null
    }

private class PathRenderer : DefaultTableCellRenderer() {
    init {
        putClientProperty("html.disable", true)
    }

    override fun setValue(value: Any?) {
        // Keep the query in the request editor, regex filter and CSV export.
        text = value.toString().substringBefore('?')
    }
}
