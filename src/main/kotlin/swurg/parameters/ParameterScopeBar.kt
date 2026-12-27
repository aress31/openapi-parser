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
    replacements: ParameterReplacements,
) : JPanel(MigLayout("insets 12 16 4 16, gap 10, novisualpadding")) {
    init {
        add(JLabel("Tool scope").styled(Styles.SCOPE))
        with(replacements) {
            for (tool in tools) {
                val checkBox = JCheckBox(tool.toolName(), tool.isInScope).styled(Styles.CHECKBOX)
                checkBox.addActionListener { tool.isInScope = checkBox.isSelected }
                add(checkBox)
            }
        }
    }
}
