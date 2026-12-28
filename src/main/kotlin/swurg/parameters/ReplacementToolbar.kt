package swurg.parameters

import burp.api.montoya.core.ToolType
import com.formdev.flatlaf.extras.components.FlatToggleButton
import org.kordamp.ikonli.feather.Feather
import swurg.parameters.replacement.MatchOptions
import swurg.parameters.replacement.ParameterReplacements
import swurg.ui.components.Toolbar
import swurg.ui.components.toolbarButton
import swurg.ui.theme.Styles
import swurg.ui.theme.Styles.CONTROL_GAP
import javax.swing.JCheckBox
import javax.swing.JSeparator
import javax.swing.SwingConstants

private val tools =
    listOf(
        ToolType.EXTENSIONS,
        ToolType.INTRUDER,
        ToolType.PROXY,
        ToolType.REPEATER,
        ToolType.SCANNER,
        ToolType.SEQUENCER,
        ToolType.TARGET,
    )

internal class ReplacementToolbar(
    private val replacements: ParameterReplacements,
    clearRules: () -> Unit,
    onMatchingChanged: (MatchOptions) -> Unit,
) : Toolbar("Apply rules in", Feather.SLIDERS) {
    private val clearButton = toolbarButton(Feather.TRASH_2, "Clear all rules, including filtered rows", "Clear all rules", clearRules)

    var canClearRules: Boolean
        get() = clearButton.isEnabled
        set(value) {
            clearButton.isEnabled = value
        }

    init {
        tools.forEach { add(toolToggle(it), "gapright 4") }
        add(JSeparator(SwingConstants.VERTICAL), "h 16!, gapx $CONTROL_GAP! $CONTROL_GAP!")

        val endpoint = JCheckBox("Match preview endpoint", replacements.matching.endpoint)
        val value = JCheckBox("Match preview value", replacements.matching.value)
        endpoint.toolTipText = "Require the same server, method, exact path and content type. Uncheck to allow matches on any host."
        value.toolTipText = "Require the field's preview value. Uncheck to overwrite values changed by you or another tool."

        fun updateMatching() {
            replacements.matching = MatchOptions(endpoint.isSelected, value.isSelected)
            onMatchingChanged(replacements.matching)
        }

        endpoint.addActionListener { updateMatching() }
        value.addActionListener { updateMatching() }
        onMatchingChanged(replacements.matching)
        add(endpoint, "gapright $CONTROL_GAP")
        add(value)
        addActions(clearButton)
    }

    private fun toolToggle(tool: ToolType) =
        FlatToggleButton().apply {
            text = tool.toolName()
            style = Styles.TOOL_TOGGLE
            toolTipText = "Apply replacement rules when $text sends a matching request"
            with(replacements) {
                isSelected = tool.isInScope
                addActionListener { tool.isInScope = isSelected }
            }
        }
}
