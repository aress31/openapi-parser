package swurg.ui.tables

import com.formdev.flatlaf.util.SystemFileChooser
import com.formdev.flatlaf.util.SystemFileChooser.APPROVE_OPTION
import com.formdev.flatlaf.util.SystemFileChooser.ApproveContext
import com.formdev.flatlaf.util.SystemFileChooser.CANCEL_OPTION
import com.formdev.flatlaf.util.SystemFileChooser.FileNameExtensionFilter
import com.formdev.flatlaf.util.SystemFileChooser.WINDOWS_DEFAULT_EXTENSION
import org.apache.commons.csv.CSVFormat
import java.io.File
import java.io.IOException
import javax.swing.JOptionPane

internal fun AnnotatedTable<*>.exportCsv() {
    val chooser = csvChooser()
    if (chooser.showSaveDialog(this) != APPROVE_OPTION) return

    try {
        tableModel.writeCsv(chooser.selectedFile.csvFile, selectedModelRows)
    } catch (e: IOException) {
        JOptionPane.showMessageDialog(this, e.message, "CSV export failed", JOptionPane.ERROR_MESSAGE)
    }
}

private fun csvChooser() =
    SystemFileChooser().apply {
        stateStoreID = "swurg.export"
        dialogTitle = "Export to CSV"
        isAcceptAllFileFilterUsed = false
        addChoosableFileFilter(FileNameExtensionFilter("CSV files", "csv"))
        putPlatformProperty(WINDOWS_DEFAULT_EXTENSION, "csv")
        setApproveCallback(::approveCsv)
    }

private val File.csvFile: File
    get() = if (extension.equals("csv", ignoreCase = true)) this else File(parentFile, "$name.csv")

private fun approveCsv(
    files: Array<File>,
    context: ApproveContext,
): Int {
    // FlatLaf already confirms overwrites for the exact name returned by the dialog.
    val selected = files.single()
    val target = selected.csvFile
    if (target == selected || !target.exists()) return APPROVE_OPTION

    val choice =
        context.showMessageDialog(
            JOptionPane.WARNING_MESSAGE,
            "Replace ${target.name}?",
            "The existing file will be overwritten.",
            1,
            "Replace",
            "Cancel",
        )
    return if (choice == 0) APPROVE_OPTION else CANCEL_OPTION
}

private fun AnnotatedTableModel.writeCsv(
    file: File,
    rows: List<Int>,
) {
    CSVFormat.DEFAULT.print(file, Charsets.UTF_8).use { csv ->
        csv.printRecord(columnDescriptions)
        for (row in rows) {
            csv.printRecord(columnDescriptions.indices.map { column -> getValueAt(row, column) })
        }
    }
}
