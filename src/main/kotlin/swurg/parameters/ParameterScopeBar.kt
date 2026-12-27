package swurg.parameters

import burp.api.montoya.core.ToolType
import swurg.ui.components.Styles
import swurg.ui.components.styled
import java.awt.Dimension
import java.awt.FlowLayout
import javax.swing.JCheckBox
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane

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
) : JScrollPane(VERTICAL_SCROLLBAR_NEVER, HORIZONTAL_SCROLLBAR_AS_NEEDED) {
    private val checkBoxes =
        tools.associateWith { tool ->
            JCheckBox(tool.toolName()).styled(Styles.CHECKBOX).apply {
                // Programmatic selection changes must not update the other document's scope.
                addActionListener { with(tableModel.replacements) { tool.isInScope = isSelected } }
            }
        }

    init {
        styled(Styles.SCOPE_BAR)
        val scope = JPanel(FlowLayout(FlowLayout.LEADING, 8, 0))
        scope.add(JLabel("Match/Replace Scope").styled(Styles.SCOPE))
        checkBoxes.values.forEach { scope.add(it) }
        setViewportView(scope)

        tableModel.onRowsChanged(::refresh)
        refresh()
    }

    override fun getPreferredSize(): Dimension =
        super.getPreferredSize().apply {
            if (width > (parent?.width ?: 0)) height += horizontalScrollBar.preferredSize.height
        }

    private fun refresh() {
        isVisible = tableModel.rowCount > 0
        with(tableModel.replacements) {
            for ((tool, checkBox) in checkBoxes) checkBox.isSelected = tool.isInScope
        }
    }
}
