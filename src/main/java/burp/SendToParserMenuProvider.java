package burp;

import static swurg.ExtensionInfo.NAME;

import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import java.awt.Component;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JMenuItem;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
final class SendToParserMenuProvider implements ContextMenuItemsProvider {
    private final Consumer<List<String>> resourceLoader;

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        var selection = event.selectedRequestResponses();
        if (selection.isEmpty()) return List.of();

        JMenuItem item = new JMenuItem("Send to " + NAME);
        item.addActionListener(e -> resourceLoader.accept(
                selection.stream().map(message -> message.request().url()).toList()));
        return List.of(item);
    }
}
