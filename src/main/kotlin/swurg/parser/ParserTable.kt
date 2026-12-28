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
        TablePanel(
            model,
            api.userInterface().swingUtils(),
            api.logging(),
            "request",
            ParserColumn.METHOD.title,
            ParserColumn.HOST.title,
            ParserColumn.CONTENT_TYPE.title,
        ) {
            ParserContextMenu(api, it, clearLog)
        }
    val table = panel.table

    val method = table.getColumn(ParserColumn.METHOD.title)
    // TODO: Display HTTP methods as coloured badges.
    method.cellRenderer = AccentRenderer(::methodColor).apply { horizontalAlignment = SwingConstants.CENTER }
    method.minWidth = scaled(86)
    method.maxWidth = scaled(116)
    for (column in ParserColumn.entries) {
        val width = column.preferredWidth ?: continue
        table.getColumn(column.title).preferredWidth = scaled(width)
    }

    // A single host is already visible in the document bar. Keep it in the model for CSV and regex.
    val host = table.getColumn(ParserColumn.HOST.title)

    fun refreshHost() {
        val show = model.hasMultipleHosts
        if (show == (table.convertColumnIndexToView(host.modelIndex) >= 0)) return
        panel.filters.setFilterVisible(host.modelIndex, show)
        if (show) {
            table.addColumn(host)
            table.moveColumn(table.columnCount - 1, host.modelIndex)
        } else {
            table.removeColumn(host)
        }
    }
    model.onRowsChanged(::refreshHost)
    refreshHost()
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
