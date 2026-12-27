package swurg.gui.tables

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest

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
    enum class Source { NONE, EXAMPLE, DOCUMENT }

    private val rows = mutableListOf<HttpRequestResponse>()

    val entries: List<HttpRequestResponse>
        get() = rows.toList()

    var source = Source.NONE
        private set

    fun addDocument(
        entries: List<HttpRequestResponse>,
        example: Boolean,
    ) {
        if (source == Source.EXAMPLE) clear()
        source = if (example) Source.EXAMPLE else Source.DOCUMENT
        if (entries.isEmpty()) {
            // A valid document can contain no supported operations.
            if (rows.isEmpty()) fireTableDataChanged()
            return
        }
        val first = rows.size
        rows.addAll(entries)
        fireTableRowsInserted(first, rows.lastIndex)
    }

    fun clear() {
        if (source == Source.NONE) return
        source = Source.NONE
        val last = rows.lastIndex
        rows.clear()
        if (last < 0) fireTableDataChanged() else fireTableRowsDeleted(0, last)
    }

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
            6 -> rows[rowIndex].annotations().let { if (it.hasNotes()) it.notes() else "N/A" }
            else -> error("Invalid column index: $columnIndex")
        }
    }

    fun requestAt(row: Int): HttpRequest = rows[row].request()

    private fun HttpRequest.parameterNames(): String =
        parameters()
            .asSequence()
            .filter { it.type() == HttpParameterType.COOKIE || it.type() == HttpParameterType.URL }
            .joinToString { it.name() }

    fun removeRows(modelRows: List<Int>) {
        if (modelRows.isEmpty()) return
        modelRows.sortedDescending().forEach(rows::removeAt)
        if (rows.isEmpty()) source = Source.NONE
        // Selected rows can be non-contiguous after sorting or filtering.
        fireTableDataChanged()
    }

    override fun highlightAt(row: Int): HighlightColor? = rows[row].annotations().highlightColor()

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        rows[row].annotations().setHighlightColor(color)
    }
}
