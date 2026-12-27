package swurg.parser

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.DocumentInfo
import swurg.openapi.ParsedDocument
import swurg.ui.tables.AnnotatedTableModel

internal class ParserTableModel : AnnotatedTableModel("#", "Scheme", "Method", "Server", "Path", "Parameters", "Description") {
    private val rows = mutableListOf<Operation>()

    val documents get() = rows.mapTo(linkedSetOf()) { it.document }
    val servers get() = rows.mapTo(linkedSetOf()) { it.origin }
    val methods get() = rows.mapTo(sortedSetOf()) { it.request.method() }
    val requests get() = rows.map { it.entry }

    override fun getRowCount() = rows.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any {
        val row = rows[rowIndex]
        return when (columnIndex) {
            0 -> rowIndex
            1 -> row.scheme
            2 -> row.request.method()
            3 -> row.server
            4 -> row.request.path()
            5 -> row.parameterNames
            6 -> row.entry.annotations().run { if (hasNotes()) notes() else "" }
            else -> error("Invalid column index: $columnIndex")
        }
    }

    override fun highlightAt(row: Int): HighlightColor? = rows[row].entry.annotations().highlightColor()

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        rows[row].entry.annotations().setHighlightColor(color)
    }

    fun requestAt(row: Int): HttpRequest = rows[row].request

    fun addDocument(document: ParsedDocument) {
        if (document.entries.isEmpty()) return
        val first = rows.size
        document.entries.mapTo(rows) { Operation(it, document.info) }
        fireTableRowsInserted(first, rows.lastIndex)
    }

    fun removeRows(modelRows: List<Int>) {
        if (modelRows.isEmpty()) return
        modelRows.sortedDescending().forEach(rows::removeAt)
        // Selected rows can be non-contiguous after sorting or filtering.
        fireTableDataChanged()
    }

    fun clear() {
        rows.clear()
        fireTableDataChanged()
    }

    // Keep the document's identity without retaining deleted requests through its entry list.
    private class Operation(
        val entry: HttpRequestResponse,
        val document: DocumentInfo,
    ) {
        val request: HttpRequest = entry.request()
        private val service = request.httpService()
        val scheme = if (service.secure()) "HTTPS" else "HTTP"
        val server =
            with(service) {
                val defaultPort = if (secure()) 443 else 80
                if (port() == defaultPort) host() else "${host()}:${port()}"
            }
        val origin = "${scheme.lowercase()}://$server"
        val parameterNames = request.parameters().joinToString { it.name() }
    }
}
