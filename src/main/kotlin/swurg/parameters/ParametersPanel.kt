package swurg.parameters

import burp.api.montoya.logging.Logging
import burp.api.montoya.ui.swing.SwingUtils
import org.kordamp.ikonli.feather.Feather
import swurg.openapi.ParsedRequest
import swurg.parameters.replacement.ParameterReplacements
import swurg.ui.components.EmptyState
import swurg.ui.components.confirmDestructiveAction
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
        val status =
            JLabel().styled(Styles.STATUS).apply {
                toolTipText = "JSON rules match the full path. Filtering keeps rules active. Adding or removing requests clears them."
            }
        val info = status.themedIcon(Feather.INFO)
        val warning = status.themedIcon(Feather.ALERT_TRIANGLE) { Styles.accent }
        val toolbar =
            ReplacementToolbar(replacements, ::clearRules) { match ->
                status.icon = if (match.endpoint && match.value) info else warning
                status.text =
                    when {
                        match.endpoint && match.value -> "Rules match the exact preview endpoint and value. Hover over a dash for details."
                        match.endpoint -> "Rules can overwrite changed values on matching preview endpoints."
                        match.value -> "Rules can apply on any host if the field matches one of its preview values."
                        else -> "Rules can overwrite any value of a matching field on any host."
                    }
            }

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
                add(status, BorderLayout.SOUTH)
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
            entry?.target?.run {
                listOfNotNull("$method $path", contentType).joinToString(" · ")
            }
        requestFilter.toolTipText = requestFilter.text?.let { "Remove filter for $it" }
        requestFilter.isVisible = entry != null
        parameters.filters.restrictTo(tableModel.selectRequest(entry))
    }

    private fun clearRules() {
        if (!confirmDestructiveAction("Clear all rules", "Clear all replacement rules, including those hidden by filters?")) return

        parameters.cancelEditing()
        tableModel.clearRules()
    }
}
