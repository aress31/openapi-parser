package swurg.parameters

import burp.api.montoya.core.ToolType
import com.formdev.flatlaf.extras.components.FlatToggleButton
import org.kordamp.ikonli.feather.Feather
import swurg.parameters.replacement.ParameterReplacements
import swurg.ui.components.Toolbar
import swurg.ui.components.toolbarButton
import swurg.ui.theme.Styles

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
) : Toolbar("Automatic replacement", Feather.SLIDERS) {
    private val clearButton = toolbarButton(Feather.TRASH_2, "Clear all rules, including filtered rows", "Clear all rules", clearRules)

    var canClearRules: Boolean
        get() = clearButton.isEnabled
        set(value) {
            clearButton.isEnabled = value
        }

    init {
        tools.forEach { add(toolToggle(it), "gapright 4") }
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
