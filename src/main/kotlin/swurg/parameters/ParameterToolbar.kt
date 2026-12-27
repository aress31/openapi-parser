package swurg.parameters

import burp.api.montoya.core.ToolType
import com.formdev.flatlaf.extras.components.FlatToggleButton
import org.kordamp.ikonli.feather.Feather
import swurg.ui.components.Styles
import swurg.ui.components.toolbarButton
import swurg.ui.tables.TableToolbar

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

internal class ParameterToolbar(
    private val replacements: ParameterReplacements,
    clearEdits: () -> Unit,
) : TableToolbar("Tool scope", Feather.SLIDERS) {
    val clearButton = toolbarButton(Feather.TRASH_2, "Clear all edits, including filtered rows", "Clear all edits", clearEdits)

    init {
        tools.forEach { add(toolToggle(it)) }
        addActions(clearButton)
    }

    private fun toolToggle(tool: ToolType) =
        FlatToggleButton().apply {
            text = tool.toolName()
            style = Styles.TOOL_TOGGLE
            toolTipText = "Apply parameter edits in $text"
            with(replacements) {
                isSelected = tool.isInScope
                addActionListener { tool.isInScope = isSelected }
            }
        }
}
