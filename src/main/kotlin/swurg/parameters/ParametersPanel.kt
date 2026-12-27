package swurg.parameters

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.ui.swing.SwingUtils
import com.formdev.flatlaf.FlatIconColors
import net.miginfocom.swing.MigLayout
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.EmptyState
import swurg.ui.components.Styles
import swurg.ui.components.styled
import swurg.ui.components.themedIcon
import swurg.ui.components.toolbarButton
import swurg.ui.tables.AccentRenderer
import swurg.ui.tables.TablePanel
import swurg.ui.tables.withEmptyState
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.SwingConstants

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "No supported parameters were found in the loaded requests."

internal class ParametersPanel(
    swingUtils: SwingUtils,
    private val replacements: ParameterReplacements,
    showParser: () -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParametersTableModel(replacements)
    private val parameters = TablePanel(tableModel, swingUtils, "parameter")
    private val emptyState =
        EmptyState(
            "/images/empty-parameters.svg",
            "No parameters",
            NO_DOCUMENT,
            JButton("Go to Parser").apply { addActionListener { showParser() } },
        )
    private val requestFilter =
        toolbarButton(Feather.X, "Show all parameters") { clearRequestFilter() }.apply {
            horizontalTextPosition = SwingConstants.LEADING
            isVisible = false
        }
    private val count = JLabel().styled(Styles.MUTED)
    private val clear =
        toolbarButton(Feather.ROTATE_CCW, "Clear all edits, including filtered rows", "Clear all edits") {
            parameters.cancelEditing()
            tableModel.clearEdits()
        }

    init {
        parameters.table.getColumn("Edited Value").cellRenderer = AccentRenderer { FlatIconColors.ACTIONS_BLUE }
        parameters.filters.add(requestFilter, "wmax 310")
        tableModel.addTableModelListener { refreshCount() }
        val content =
            JPanel(BorderLayout()).apply {
                add(ParameterScopeBar(replacements), BorderLayout.NORTH)
                add(parameters)
                add(footer(), BorderLayout.SOUTH)
            }
        add(content.withEmptyState(tableModel, emptyState))
    }

    fun updateRequests(requests: List<HttpRequestResponse>) {
        parameters.cancelEditing()
        clearRequestFilter()
        emptyState.message = if (requests.isEmpty()) NO_DOCUMENT else NO_PARAMETERS
        tableModel.updateParameters(requests.distinctParameters())
    }

    fun showParametersFor(request: HttpRequest) {
        val keys = request.parameters().mapTo(hashSetOf()) { it.parameterKey() }
        requestFilter.text = "${request.method()} ${request.pathWithoutQuery()}"
        requestFilter.isVisible = true
        parameters.filters.clearText()
        parameters.filters.restrictTo { tableModel.parameterAt(it) in keys }
    }

    private fun clearRequestFilter() {
        requestFilter.isVisible = false
        parameters.filters.restrictTo(null)
    }

    private fun refreshCount() {
        val edits = replacements.editCount
        count.text = if (edits == 1) "1 edit" else "$edits edits"
        clear.isEnabled = edits > 0
    }

    private fun footer() =
        JPanel(MigLayout("insets 8 12, fillx, gap 10 4, novisualpadding")).apply {
            val status =
                JLabel("Edits apply across hosts when the name, type and original value match in a selected tool.").apply {
                    icon = themedIcon(Feather.INFO)
                }
            add(status, "growx, pushx, wmin 0")
            add(count)
            add(clear)
            add(
                JLabel(
                    "Double-click Edited Value to edit. Clear the cell to revert. Adding or removing requests clears all edits.",
                ).styled(Styles.MUTED),
                "newline, span, wmin 0",
            )
        }
}
