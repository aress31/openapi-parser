package swurg.parser

import burp.api.montoya.core.HighlightColor
import swurg.openapi.DocumentInfo
import swurg.openapi.ParsedDocument
import swurg.openapi.ParsedRequest
import swurg.ui.tables.AnnotatedTableModel

internal class ParserTableModel : AnnotatedTableModel(ParserColumn.entries.map(ParserColumn::title)) {
    private val rows = mutableListOf<Row>()

    val documents: Set<DocumentInfo> get() = rows.mapTo(linkedSetOf()) { it.document }
    val hosts: Set<String> get() = rows.mapTo(linkedSetOf()) { it.entry.origin }
    val requests: List<ParsedRequest> get() = rows.map { it.entry }
    val hasMultipleHosts: Boolean
        get() {
            val first = rows.firstOrNull()?.entry?.origin ?: return false
            return rows.any { it.entry.origin != first }
        }

    override fun getRowCount() = rows.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val row = rows[rowIndex]
        return when (ParserColumn.entries[columnIndex]) {
            ParserColumn.INDEX -> rowIndex
            ParserColumn.METHOD -> row.entry.target.method
            ParserColumn.HOST -> row.entry.origin
            ParserColumn.PATH -> row.path
            ParserColumn.CONTENT_TYPE -> row.entry.target.contentType
            ParserColumn.PARAMETERS -> row.parameterNames
            ParserColumn.DESCRIPTION -> row.entry.description
        }
    }

    override fun highlightAt(row: Int) = rows[row].highlight

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        rows[row].highlight = color
    }

    fun entryAt(row: Int) = rows[row].entry

    fun addDocuments(documents: List<ParsedDocument>) {
        val first = rows.size
        for (document in documents) {
            document.entries.mapTo(rows) { Row(it, document.info) }
        }
        if (rows.size > first) fireTableRowsInserted(first, rows.lastIndex)
    }

    fun removeRows(modelRows: List<Int>) {
        if (modelRows.isEmpty()) return
        // Selected rows can be non-contiguous after sorting or filtering.
        val selected = modelRows.mapTo(hashSetOf(), rows::get)
        rows.removeAll(selected)
        fireTableDataChanged()
    }

    fun clear() {
        rows.clear()
        fireTableDataChanged()
    }

    // Keep the document's identity without retaining deleted requests through its entry list.
    private class Row(
        val entry: ParsedRequest,
        val document: DocumentInfo,
    ) {
        val path = entry.request.path()
        val parameterNames = entry.parameters.takeIf { it.isNotEmpty() }?.joinToString { it.name }
        var highlight = HighlightColor.NONE
    }
}
