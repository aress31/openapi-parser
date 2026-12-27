package swurg.gui;

import static swurg.ExtensionInfo.NAME;

import burp.api.montoya.MontoyaApi;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Insets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import javax.swing.Box;
import javax.swing.JLabel;
import javax.swing.JSeparator;
import javax.swing.JTabbedPane;
import javax.swing.border.EmptyBorder;
import org.kordamp.ikonli.feather.Feather;
import org.kordamp.ikonli.swing.FontIcon;
import swurg.gui.tables.ParserTableModel;
import swurg.gui.tables.ParserTableModel.Source;
import swurg.parameters.ParameterReplacements;

public final class ExtensionTabs extends JTabbedPane {
    private static final Color ACCENT = new Color(0xf57534);
    private final ParserPanel parserPanel;

    public ExtensionTabs(MontoyaApi api, ExecutorService loader, ParameterReplacements replacements) {
        var model = new ParserTableModel();
        parserPanel = new ParserPanel(api, model, loader);
        var parametersPanel = new ParametersPanel(api.userInterface().swingUtils(), replacements);

        // Let Burp's look and feel draw the tabs. These properties affect only this pane.
        putClientProperty("JTabbedPane.leadingComponent", brand());
        putClientProperty("JTabbedPane.tabHeight", 50);
        putClientProperty("JTabbedPane.tabInsets", new Insets(0, 18, 0, 18));
        putClientProperty(
                "FlatLaf.style",
                "textIconGap: 8; tabSelectionHeight: 3; underlineColor: #f57534; inactiveUnderlineColor: #f57534");
        setFont(getFont().deriveFont(Font.BOLD, getFont().getSize2D() + 1));
        addTab("Parser", FontIcon.of(Feather.GRID, 16), parserPanel);
        addTab("Parameters", FontIcon.of(Feather.SLIDERS, 16), parametersPanel);
        addTab("About", FontIcon.of(Feather.INFO, 16), new AboutPanel(api.logging()));
        addChangeListener(event -> updateIconColors());
        addPropertyChangeListener("foreground", event -> updateIconColors());
        updateIconColors();

        model.addTableModelListener(event -> {
            parametersPanel.setRequests(model.entries(), model.getSource());
            String hint = model.getSource() == Source.EXAMPLE ? "Example edits do not affect live requests" : null;
            setToolTipTextAt(indexOfComponent(parametersPanel), hint);
        });
    }

    public void loadResources(List<String> resources) {
        parserPanel.loadResources(resources);
    }

    private static Box brand() {
        Box brand = Box.createHorizontalBox();
        brand.setBorder(new EmptyBorder(0, 18, 0, 12));
        brand.add(new SvgImage("/images/logo.svg", 28, 28, ""));
        brand.add(Box.createHorizontalStrut(10));
        JLabel name = new JLabel(NAME);
        name.setFont(name.getFont().deriveFont(Font.BOLD, name.getFont().getSize2D() + 4));
        brand.add(name);
        brand.add(Box.createHorizontalStrut(18));
        JSeparator divider = new JSeparator(VERTICAL);
        divider.setPreferredSize(new Dimension(divider.getPreferredSize().width, 22));
        divider.setMaximumSize(divider.getPreferredSize());
        brand.add(divider);
        return brand;
    }

    private void updateIconColors() {
        if (getForeground() == null) return;
        for (int i = 0; i < getTabCount(); i++) {
            if (getIconAt(i) instanceof FontIcon icon) {
                icon.setIconColor(i == getSelectedIndex() ? ACCENT : getForeground());
            }
        }
    }
}
