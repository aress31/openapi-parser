package swurg.parser

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.DocumentSource
import swurg.openapi.ParsedDocument
import swurg.ui.tables.AnnotatedTableModel

internal class ParserTableModel :
    AnnotatedTableModel(
        "#",
        "Scheme",
        "Method",
        "Server",
        "Path",
        "Parameters (COOKIE, URL)",
        "Description",
    ) {
    private val rows = mutableListOf<HttpRequestResponse>()
    private var source: DocumentSource? = null

    override fun getRowCount() = rows.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any {
        val request = requestAt(rowIndex)
        return when (columnIndex) {
            0 -> rowIndex
            1 -> if (request.httpService().secure()) "HTTPS" else "HTTP"
            2 -> request.method()
            3 -> request.httpService().host()
            4 -> request.path()
            5 -> request.parameterNames()
            6 -> rows[rowIndex].annotations().run { if (hasNotes()) notes() else "N/A" }
            else -> error("Invalid column index: $columnIndex")
        }
    }

    fun requestAt(row: Int): HttpRequest = rows[row].request()

    private fun HttpRequest.parameterNames(): String =
        parameters()
            .asSequence()
            .filter { it.type() == HttpParameterType.COOKIE || it.type() == HttpParameterType.URL }
            .joinToString { it.name() }

    override fun highlightAt(row: Int): HighlightColor? = rows[row].annotations().highlightColor()

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        rows[row].annotations().setHighlightColor(color)
    }

    fun onRequestsChanged(listener: (List<HttpRequestResponse>, DocumentSource?) -> Unit) {
        addTableModelListener { listener(rows.toList(), source) }
    }

    fun addDocument(document: ParsedDocument) {
        // Switching between the example and imports replaces the rows in a single update.
        val replacing = source != null && source != document.source
        if (replacing) rows.clear()
        source = document.source
        val first = rows.size
        rows.addAll(document.entries)
        when {
            replacing || rows.isEmpty() -> fireTableDataChanged()
            first < rows.size -> fireTableRowsInserted(first, rows.lastIndex)
        }
    }

    fun removeRows(modelRows: List<Int>) {
        if (modelRows.isEmpty()) return
        modelRows.sortedDescending().forEach(rows::removeAt)
        if (rows.isEmpty()) source = null
        // Selected rows can be non-contiguous after sorting or filtering.
        fireTableDataChanged()
    }

    fun clear() {
        if (source == null) return
        source = null
        val last = rows.lastIndex
        rows.clear()
        if (last < 0) fireTableDataChanged() else fireTableRowsDeleted(0, last)
    }
}
