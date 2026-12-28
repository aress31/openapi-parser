package swurg.parser

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse
import burp.api.montoya.ui.hotkey.HotKey
import burp.api.montoya.ui.hotkey.HotKeyEvent
import burp.api.montoya.ui.hotkey.HotKeyHandler
import com.formdev.flatlaf.util.SystemInfo
import org.kordamp.ikonli.feather.Feather
import swurg.EXTENSION_NAME
import swurg.parser.document.DocumentSource
import swurg.ui.components.menuShortcut
import swurg.ui.theme.themedIcon
import java.awt.Component
import java.util.Optional
import javax.swing.JComponent
import javax.swing.JMenuItem
import javax.swing.SwingUtilities
import kotlin.jvm.optionals.getOrNull

private const val SHORTCUT_KEY = 'P'

internal class SendToParserAction(
    private val loadResources: (List<DocumentSource>) -> Unit,
) : ContextMenuItemsProvider,
    HotKey,
    HotKeyHandler {
    private val shortcut = menuShortcut(SHORTCUT_KEY.code)

    override fun name() = "Send to $EXTENSION_NAME"

    override fun hotkey() = if (SystemInfo.isMacOS) "Cmd+$SHORTCUT_KEY" else "Ctrl+$SHORTCUT_KEY"

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val selection = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (selection.isEmpty()) return emptyList()

        val item =
            JMenuItem(name()).apply {
                icon = themedIcon(Feather.GRID)
                // Swing displays the shortcut. Montoya handles the keypress.
                accelerator = shortcut
                SwingUtilities.getUIInputMap(this, JComponent.WHEN_IN_FOCUSED_WINDOW)?.remove(shortcut)
                addActionListener { send(selection) }
            }
        return listOf(item)
    }

    override fun handle(event: HotKeyEvent) {
        val selection = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (selection.isNotEmpty()) send(selection)
    }

    private fun send(selection: List<HttpRequestResponse>) {
        loadResources(selection.map { DocumentSource(it.request().url(), it.response()) })
    }

    private fun Optional<MessageEditorHttpRequestResponse>.asSelection() = listOfNotNull(getOrNull()?.requestResponse())
}
