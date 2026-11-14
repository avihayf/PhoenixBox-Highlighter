package burp;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.FlowLayout;

/** EDT-only controls; all potentially blocking work belongs to the collector worker. */
final class OrganizerCollectorPanel extends JPanel {
    private final OrganizerCollector collector;
    private final JTextField target = named(new JTextField(30), "target");
    private final JCheckBox includeRoot = named(new JCheckBox("Include root domain"), "includeRoot");
    private final JButton enable = named(new JButton("Enable collection"), "enable");
    private final JButton apply = named(new JButton("Apply and rescan"), "apply");
    private final JButton stop = named(new JButton("Stop collection"), "stop");
    private final JLabel validation = named(new JLabel(), "validation");
    private final JLabel state = named(new JLabel(), "state");
    private final JLabel counts = named(new JLabel(), "counts");
    private final JLabel message = new JLabel();
    private final JProgressBar progress = new JProgressBar();
    private final Timer timer;

    OrganizerCollectorPanel(OrganizerCollector collector) {
        this.collector = collector;
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBorder(BorderFactory.createCompoundBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12),
                BorderFactory.createTitledBorder("Unique request collector")));
        target.setText(collector.snapshot().config().target());
        includeRoot.setSelected(collector.snapshot().config().includeRoot());
        target.setToolTipText("Exact host example.com, or subdomains *.example.com");
        add(row(new JLabel("Domain:"), target, includeRoot));
        add(row(enable, apply, stop));
        add(row(validation));
        add(row(state));
        progress.setStringPainted(true);
        add(row(progress));
        add(row(counts));
        add(row(message));
        JLabel help = named(new JLabel("<html>Imports retained Proxy history and collects new Proxy traffic, without replaying requests.<br>"
                + "One entry across all containers. Query, form and JSON values are ignored; names and paths matter.<br>"
                + "Other or malformed bodies compare body bytes and may keep more entries. Collection starts off after reload.<br>"
                + "Live requests wait up to 2 seconds for a response; later responses do not replace existing Organizer entries.</html>"), "help");
        add(row(help));
        target.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { scopeEdited(); }
            public void removeUpdate(DocumentEvent e) { scopeEdited(); }
            public void changedUpdate(DocumentEvent e) { scopeEdited(); }
        });
        enable.addActionListener(e -> start());
        apply.addActionListener(e -> start());
        stop.addActionListener(e -> { collector.stop(); refresh(); });
        scopeEdited();
        refresh();
        timer = new Timer(250, e -> refresh());
        timer.start();
    }

    void stop() { timer.stop(); }

    private void scopeEdited() {
        boolean wildcard = target.getText().trim().startsWith("*.");
        includeRoot.setEnabled(wildcard);
        if (!wildcard) includeRoot.setSelected(false);
    }

    private void start() {
        try {
            collector.start(new CollectorSettings.Config(target.getText(), includeRoot.isSelected()));
            validation.setText("");
        } catch (IllegalArgumentException | IllegalStateException e) {
            validation.setText(e.getMessage());
        }
        refresh();
    }

    private void refresh() {
        var view = collector.snapshot();
        boolean active = view.phase() == OrganizerCollector.Phase.INDEXING
                || view.phase() == OrganizerCollector.Phase.SCANNING || view.phase() == OrganizerCollector.Phase.COLLECTING;
        enable.setEnabled(view.phase() == OrganizerCollector.Phase.DISABLED || view.phase() == OrganizerCollector.Phase.ERROR);
        apply.setEnabled(active);
        stop.setEnabled(active);
        state.setText("State: " + view.phase() + " · Target: " + (view.config().target().isEmpty() ? "(not configured)" : view.config().target()));
        counts.setText("Added: " + view.added() + " · Duplicates: " + view.duplicates()
                + " · Opaque comparisons: " + view.opaqueComparisons() + " · Failures: " + view.failures()
                + " · Pending: " + view.pending());
        message.setText(view.message());
        progress.setIndeterminate(view.phase() == OrganizerCollector.Phase.INDEXING);
        progress.setMaximum((int)Math.max(1, Math.min(Integer.MAX_VALUE, view.historyTotal())));
        progress.setValue((int)Math.min(Integer.MAX_VALUE, view.historyProcessed()));
        progress.setString(view.historyTotal() < 0 ? "Reading history…" : "History: " + view.historyProcessed() + " / " + view.historyTotal());
    }

    private static JPanel row(JComponent... components) {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4)) {
            @Override public java.awt.Dimension getMaximumSize() {
                return new java.awt.Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
        };
        for (JComponent component : components) row.add(component);
        row.setAlignmentX(LEFT_ALIGNMENT);
        return row;
    }

    private static <T extends JComponent> T named(T component, String name) {
        component.setName(name);
        return component;
    }
}
