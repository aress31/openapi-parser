package swurg.parser

import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.ui.components.themedIcon
import java.awt.Component
import javax.swing.JMenuItem

internal class SendToParserMenuProvider(
    private val loadResources: (List<String>) -> Unit,
) : ContextMenuItemsProvider {
    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val selection = event.selectedRequestResponses()
        if (selection.isEmpty()) return emptyList()

        val item =
            JMenuItem("Send to $EXTENSION_NAME").apply {
                icon = themedIcon(Feather.GRID)
                addActionListener { loadResources(selection.map { it.request().url() }) }
            }
        return listOf(item)
    }
}
