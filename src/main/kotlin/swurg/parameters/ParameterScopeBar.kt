package swurg.parameters

import burp.api.montoya.core.ToolType
import net.miginfocom.swing.MigLayout
import swurg.ui.components.Styles
import swurg.ui.components.styled
import javax.swing.JCheckBox
import javax.swing.JLabel
import javax.swing.JPanel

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

internal class ParameterScopeBar(
    private val tableModel: ParametersTableModel,
) : JPanel(MigLayout("insets 12 10 12 10, gap 8, novisualpadding")) {
    private val checkBoxes =
        tools.associateWith { tool ->
            JCheckBox(tool.toolName()).styled(Styles.CHECKBOX).apply {
                // Programmatic selection changes must not update the other document's scope.
                addActionListener { with(tableModel.replacements) { tool.isInScope = isSelected } }
            }
        }

    init {
        add(JLabel("Match/Replace Scope").styled(Styles.SCOPE))
        checkBoxes.values.forEach { add(it) }

        tableModel.onRowsChanged(::refresh)
        refresh()
    }

    private fun refresh() {
        isVisible = tableModel.rowCount > 0
        with(tableModel.replacements) {
            for ((tool, checkBox) in checkBoxes) checkBox.isSelected = tool.isInScope
        }
    }
}
