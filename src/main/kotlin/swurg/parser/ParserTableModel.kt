package swurg.parser

import burp.api.montoya.core.HighlightColor
import swurg.openapi.DocumentInfo
import swurg.openapi.ParsedDocument
import swurg.openapi.ParsedRequest
import swurg.ui.tables.AnnotatedTableModel

internal class ParserTableModel : AnnotatedTableModel(ParserColumn.entries.map(ParserColumn::title)) {
    private val rows = mutableListOf<Operation>()

    val documents: Set<DocumentInfo> get() = rows.mapTo(linkedSetOf()) { it.document }
    val hosts: Set<String> get() = rows.mapTo(linkedSetOf()) { it.host }
    val requests get() = rows.map { it.entry }

    override fun getRowCount() = rows.size

    override fun getValueAt(
        rowIndex: Int,
        columnIndex: Int,
    ): Any? {
        val row = rows[rowIndex]
        return when (ParserColumn.entries[columnIndex]) {
            ParserColumn.INDEX -> rowIndex
            ParserColumn.METHOD -> row.entry.request.method()
            ParserColumn.HOST -> row.host
            ParserColumn.PATH -> row.entry.request.path()
            ParserColumn.CONTENT_TYPE -> row.entry.contentType
            ParserColumn.PARAMETERS -> row.parameterNames
            ParserColumn.DESCRIPTION -> row.entry.annotations.run { if (hasNotes()) notes() else null }
        }
    }

    override fun highlightAt(row: Int): HighlightColor? = rows[row].entry.annotations.highlightColor()

    override fun setHighlight(
        row: Int,
        color: HighlightColor,
    ) {
        rows[row].entry.annotations.setHighlightColor(color)
    }

    fun entryAt(row: Int) = rows[row].entry

    fun addDocument(document: ParsedDocument) {
        val first = rows.size
        document.entries.mapTo(rows) { Operation(it, document.info) }
        fireTableRowsInserted(first, rows.lastIndex)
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
    private class Operation(
        val entry: ParsedRequest,
        val document: DocumentInfo,
    ) {
        val host =
            entry.request
                .httpService()
                .toString()
                .lowercase()
        val parameterNames = entry.parameters.takeIf { it.isNotEmpty() }?.joinToString { it.name }
    }
}
