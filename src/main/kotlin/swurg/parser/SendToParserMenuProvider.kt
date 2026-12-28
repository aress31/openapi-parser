package swurg.parser

import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.parser.document.DocumentSource
import swurg.ui.theme.themedIcon
import java.awt.Component
import javax.swing.JMenuItem

internal class SendToParserMenuProvider(
    private val loadResources: (List<DocumentSource>) -> Unit,
) : ContextMenuItemsProvider {
    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val selection = event.selectedRequestResponses()
        if (selection.isEmpty()) return emptyList()

        val item =
            JMenuItem("Send to $EXTENSION_NAME").apply {
                icon = themedIcon(Feather.GRID)
                addActionListener { loadResources(selection.map { DocumentSource(it.request().url(), it.response()) }) }
            }
        return listOf(item)
    }
}
