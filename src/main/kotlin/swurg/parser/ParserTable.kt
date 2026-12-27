package swurg.parser

import burp.api.montoya.MontoyaApi
import com.formdev.flatlaf.FlatIconColors
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.TablePanel
import swurg.ui.theme.scaled
import javax.swing.SwingConstants

internal fun parserTable(
    api: MontoyaApi,
    model: ParserTableModel,
    clearLog: () -> Unit,
): TablePanel<ParserTableModel> {
    val panel =
        TablePanel(model, api.userInterface().swingUtils(), api.logging(), "operation", ParserColumn.METHOD.title) {
            ParserContextMenu(api, it, clearLog)
        }
    val table = panel.table

    fun viewIndex(column: ParserColumn) = table.convertColumnIndexToView(column.ordinal)
    table.moveColumn(viewIndex(ParserColumn.METHOD), 1)
    table.moveColumn(viewIndex(ParserColumn.DESCRIPTION), viewIndex(ParserColumn.PARAMETERS))
    val method = table.getColumn(ParserColumn.METHOD.title)
    // TODO: Display HTTP methods as coloured badges.
    method.cellRenderer = AccentRenderer(::methodColor).apply { horizontalAlignment = SwingConstants.CENTER }
    method.minWidth = scaled(86)
    method.maxWidth = scaled(116)
    for (column in ParserColumn.entries) {
        val width = column.preferredWidth ?: continue
        table.getColumn(column.title).preferredWidth = scaled(width)
    }

    // Hide redundant columns only in the view. Filters and CSV still see the complete request.
    val scheme = table.getColumn(ParserColumn.SCHEME.title).apply { maxWidth = scaled(96) }
    val serverColumns = listOf(scheme, table.getColumn(ParserColumn.SERVER.title))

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
