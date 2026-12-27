package swurg.parameters

import swurg.openapi.RequestParameter
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer

internal const val REPLACEMENT_TITLE = "Replacement Value"
internal const val UNKNOWN_DATA_TYPE = "Unknown"
private const val NO_PARAMETER_TYPE = "\u2014"

// The request preview and the replacement table share the same parameter columns.
internal enum class ParameterColumn(
    val title: String,
) {
    NAME("Name"),
    LOCATION("Location"),
    TYPE("Parameter Type"),
    DATA_TYPE("Data Type"),
    ORIGINAL("Original Value"),
    ;

    inline fun value(
        parameter: RequestParameter,
        dataTypes: () -> Set<String>,
    ): String =
        when (this) {
            NAME -> parameter.name
            LOCATION -> parameter.location.replaceFirstChar(Char::uppercaseChar)
            TYPE -> parameter.type?.name ?: NO_PARAMETER_TYPE
            DATA_TYPE -> dataTypes().joinToString(" | ").ifEmpty { UNKNOWN_DATA_TYPE }
            ORIGINAL -> parameter.value
        }

    companion object {
        val titles get() = Array(entries.size) { entries[it].title }
    }
}

internal fun JTable.installParameterTypeRenderer() {
    getColumn(ParameterColumn.TYPE.title).cellRenderer = ParameterTypeRenderer()
}

private class ParameterTypeRenderer : DefaultTableCellRenderer() {
    override fun setValue(value: Any?) {
        super.setValue(value)
        toolTipText = if (value == NO_PARAMETER_TYPE) "Burp has no corresponding parameter type for path or header values." else null
    }
}
