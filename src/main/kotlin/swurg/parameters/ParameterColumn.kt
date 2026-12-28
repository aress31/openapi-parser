package swurg.parameters

import swurg.openapi.RequestParameter
import swurg.ui.tables.TextCellRenderer
import javax.swing.JTable

// The request preview and the replacement table share the same parameter columns.
internal enum class ParameterColumn(
    val title: String,
) {
    NAME("Name"),
    LOCATION("Location"),
    TYPE("Parameter Type"),
    DATA_TYPE("Data Type"),
    PREVIEW("Preview Value"),
    ;

    inline fun value(
        parameter: RequestParameter,
        dataTypes: () -> Set<String>,
    ): String? =
        when (this) {
            NAME -> parameter.name
            LOCATION -> parameter.location.value
            TYPE -> parameter.type?.name
            DATA_TYPE -> dataTypes().joinToString(" | ").ifEmpty { null }
            PREVIEW -> parameter.previewValue
        }
}

internal fun JTable.installParameterTypeRenderer() {
    getColumn(ParameterColumn.TYPE.title).cellRenderer =
        TextCellRenderer("Burp has no parameter type for paths or headers. Header values can still be replaced.")
}
