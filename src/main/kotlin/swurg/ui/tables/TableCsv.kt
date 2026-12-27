package swurg.ui.tables

import org.apache.commons.csv.CSVFormat
import java.io.File

internal fun AnnotatedTableModel.writeCsv(
    file: File,
    rows: List<Int>,
) {
    val output = if (file.extension.equals("csv", ignoreCase = true)) file else File(file.parentFile, "${file.name}.csv")
    CSVFormat.DEFAULT.print(output, Charsets.UTF_8).use { csv ->
        csv.printRecord(columnDescriptions)
        for (row in rows) {
            csv.printRecord(columnDescriptions.indices.map { column -> getValueAt(row, column) })
        }
    }
}
