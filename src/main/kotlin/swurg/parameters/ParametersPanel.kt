package swurg.parameters

import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.parameters.replacement.ParameterReplacements
import swurg.ui.components.EmptyState
import swurg.ui.components.confirmClear
import swurg.ui.components.toolbarButton
import swurg.ui.tables.withEmptyState
import swurg.ui.theme.Styles
import swurg.ui.theme.styled
import swurg.ui.theme.themedIcon
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.SwingConstants

private const val NO_DOCUMENT = "Load an API document in the Parser tab to view its parameters."
private const val NO_PARAMETERS = "The loaded requests have no parameters."

internal class ParametersPanel(
    swingUtils: SwingUtils,
    logging: Logging,
    replacements: ParameterReplacements,
    showParser: () -> Unit,
) : JPanel(BorderLayout()) {
    private val tableModel = ParametersTableModel(replacements)
    private val parameters = parametersTable(tableModel, swingUtils, logging)
    private val emptyState =
        EmptyState(
            "/images/empty-parameters.svg",
            "No parameters",
            NO_DOCUMENT,
            JButton("Go to Parser").apply { addActionListener { showParser() } },
        )
    private val requestFilter =
        toolbarButton(Feather.X, "Remove request filter") { showParametersFor(null) }.apply {
            horizontalTextPosition = SwingConstants.LEADING
            isVisible = false
        }

    init {
        parameters.filters.addChip(requestFilter)
        val ruleCount = JLabel().styled(Styles.MUTED).apply { toolTipText = "Includes rules hidden by filters" }
        val toolbar = ReplacementToolbar(replacements, ::clearRules)

        parameters.filters.addCount(ruleCount) { filtered ->
            val count = replacements.ruleCount
            val label = if (count == 1) "1 rule" else "$count rules"
            ruleCount.text = if (filtered) "$label total" else label
            toolbar.canClearRules = count > 0
        }

        val content =
            JPanel(BorderLayout()).apply {
                add(toolbar, BorderLayout.NORTH)
                add(parameters)
                add(footer(), BorderLayout.SOUTH)
            }
        add(content.withEmptyState(tableModel, emptyState))
    }

    fun updateRequests(requests: List<ParsedRequest>) {
        parameters.cancelEditing()
        showParametersFor(null)
        emptyState.message = if (requests.isEmpty()) NO_DOCUMENT else NO_PARAMETERS
        tableModel.updateParameters(requests)
    }

    fun showParametersFor(entry: ParsedRequest?) {
        requestFilter.text =
            entry?.let {
                val endpoint = "${it.request.method()} ${it.request.pathWithoutQuery()}"
                listOfNotNull(endpoint, it.contentType).joinToString(" · ")
            }
        requestFilter.toolTipText = requestFilter.text?.let { "Remove filter for $it" }
        requestFilter.isVisible = entry != null
        parameters.filters.restrictTo(tableModel.selectRequest(entry))
    }

    private fun clearRules() {
        if (!confirmClear("Clear all rules", "Clear all replacement rules, including those hidden by filters?")) return

        parameters.cancelEditing()
        tableModel.clearRules()
    }

    private fun footer() =
        JLabel(
            "Select tools to replace URL, BODY, COOKIE and JSON values on send. " +
                "For repeated JSON field names, only the first occurrence is checked.",
        ).styled(Styles.STATUS).apply {
            icon = themedIcon(Feather.INFO)
            toolTipText =
                "Rules apply to matching loaded endpoints, even when filtered out. Adding or removing requests clears all rules."
        }
}
