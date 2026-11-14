package burp;

import org.junit.jupiter.api.Test;
import javax.swing.*;
import java.awt.Component;
import java.awt.Container;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OrganizerCollectorPanelTest {
    @Test void controlsRequireScopeAndPreserveActiveScopeUntilApply() throws Exception {
        try (var rig = new OrganizerCollectorTest.Rig()) {
            AtomicReference<OrganizerCollectorPanel> panel = new AtomicReference<>();
            SwingUtilities.invokeAndWait(() -> {
                panel.set(new OrganizerCollectorPanel(rig.collector));
                var p = panel.get();
                try {
                    JTextField target = find(p, "target", JTextField.class);
                    JCheckBox root = find(p, "includeRoot", JCheckBox.class);
                    assertFalse(root.isEnabled());
                    find(p, "enable", JButton.class).doClick();
                    assertEquals(OrganizerCollector.Phase.DISABLED, rig.collector.snapshot().phase());
                    assertFalse(find(p, "validation", JLabel.class).getText().isEmpty());
                    p.setSize(1200, 600);
                    p.doLayout();
                    JLabel validation = find(p, "validation", JLabel.class);
                    assertTrue(validation.getParent().getHeight() >= validation.getPreferredSize().height + 8,
                            "validation row expands after initially empty label gains text");
                    target.setText("*.example.com");
                    assertTrue(root.isEnabled());
                    root.setSelected(true);
                    find(p, "enable", JButton.class).doClick();
                    assertEquals("*.example.com", rig.collector.snapshot().config().target());
                    assertTrue(rig.collector.snapshot().config().includeRoot());
                    target.setText("other.com");
                    assertFalse(root.isEnabled());
                    assertEquals("*.example.com", rig.collector.snapshot().config().target());
                    find(p, "apply", JButton.class).doClick();
                    assertEquals("other.com", rig.collector.snapshot().config().target());
                    find(p, "stop", JButton.class).doClick();
                    assertEquals(OrganizerCollector.Phase.DISABLED, rig.collector.snapshot().phase());
                    assertTrue(find(p, "enable", JButton.class).isEnabled());
                    String help = find(p, "help", JLabel.class).getText();
                    assertTrue(help.contains("JSON"));
                    assertTrue(help.contains("body bytes"));
                } finally { p.stop(); }
            });
        }
    }

    @Test void showsSavedConfigurationAndRetainsCountersAfterStop() throws Exception {
        try (var rig = new OrganizerCollectorTest.Rig()) {
            rig.history.add(OrganizerCollectorTest.history(CollectorFixtures.query("/"), 1));
            rig.start();
            SwingUtilities.invokeAndWait(() -> {
                var panel = new OrganizerCollectorPanel(rig.collector);
                try {
                    assertEquals("example.com", find(panel, "target", JTextField.class).getText());
                    find(panel, "stop", JButton.class).doClick();
                    assertTrue(find(panel, "counts", JLabel.class).getText().contains("Added: 1"));
                    assertTrue(find(panel, "state", JLabel.class).getText().contains("DISABLED"));
                } finally { panel.stop(); }
            });
        }
    }

    static <T extends Component> T find(Container parent, String name, Class<T> type) {
        for (Component child : parent.getComponents()) {
            if (name.equals(child.getName())) return type.cast(child);
            if (child instanceof Container container) {
                T result = findOrNull(container, name, type);
                if (result != null) return result;
            }
        }
        throw new AssertionError("Missing component " + name);
    }
    private static <T extends Component> T findOrNull(Container parent, String name, Class<T> type) {
        try { return find(parent, name, type); }
        catch (AssertionError missing) { return null; }
    }
}
