package swurg.parser

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.FlatIconColors
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.TablePanel
import swurg.ui.theme.scaled
import javax.swing.SwingConstants

private val preferredWidths = mapOf("Path" to 250, "Description" to 230, "Parameters" to 170, "Server" to 180)

internal fun parserTable(
    api: MontoyaApi,
    model: ParserTableModel,
    clearLog: () -> Unit,
): TablePanel<ParserTableModel> {
    val panel =
        TablePanel(model, api.userInterface().swingUtils(), api.logging(), "operation", "Method") {
            ParserContextMenu(api, it, clearLog)
        }
    val table = panel.table
    // Keep the exported column order independent of the workspace layout.
    table.moveColumn(table.columnModel.getColumnIndex("Method"), 1)
    table.moveColumn(table.columnModel.getColumnIndex("Description"), table.columnModel.getColumnIndex("Parameters"))
    val method = table.getColumn("Method")
    method.cellRenderer = AccentRenderer(::methodColor).apply { horizontalAlignment = SwingConstants.CENTER }
    method.minWidth = scaled(86)
    method.maxWidth = scaled(116)
    for ((name, width) in preferredWidths) table.getColumn(name).preferredWidth = scaled(width)

    // Hide redundant columns only in the view. Filters and CSV still see the complete request.
    table.getColumn("Scheme").maxWidth = scaled(96)
    val serverColumns = listOf(table.getColumn("Scheme"), table.getColumn("Server"))

    fun refreshServerColumns() {
        val show = model.hasMultipleServers
        for ((index, column) in serverColumns.withIndex()) {
            val visible = table.convertColumnIndexToView(column.modelIndex) >= 0
            if (visible == show) continue
            if (show) {
                table.addColumn(column)
                table.moveColumn(table.columnCount - 1, 2 + index)
            } else {
                table.removeColumn(column)
            }
        }
    }
    model.onRowsChanged(::refreshServerColumns)
    refreshServerColumns()
    return panel
}

private fun methodColor(method: String) =
    when (method) {
        "GET" -> FlatIconColors.ACTIONS_GREEN
        "POST" -> FlatIconColors.ACTIONS_BLUE
        "PUT" -> FlatIconColors.ACTIONS_YELLOW
        "PATCH" -> FlatIconColors.OBJECTS_PURPLE
        "DELETE" -> FlatIconColors.ACTIONS_RED
        "OPTIONS" -> FlatIconColors.OBJECTS_PINK
        else -> null
    }
