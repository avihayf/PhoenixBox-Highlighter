package burp;

import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.SwingUtilities;
import java.awt.Container;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class HighlighterTabTest {
    private static final String CLIENT = "client-abcdefghijklmnop";
    private final AtomicLong now = new AtomicLong(1_000);
    private final PairingService pairing = new PairingService(null, "old-code", now::get);
    private final SyncService sync = mock(SyncService.class);

    private HighlighterTab tab() {
        return new HighlighterTab(pairing::manualToken, () -> "listening",
                () -> pairing.revokeAll("new-code"), sync::releaseNow, sync, pairing);
    }

    @Test
    void manualOnlyUserCanReplaceTheCodeAndReleaseListeners() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            HighlighterTab panel = tab();
            try {
                JButton reset = button(panel, "Reset pairing code");
                assertNotNull(reset);
                assertTrue(reset.isVisible());
                reset.doClick(0);
                assertFalse(pairing.isAuthorized("Bearer old-code"));
                assertTrue(pairing.isAuthorized("Bearer new-code"));
                verify(sync).releaseNow();
            } finally {
                panel.stop();
            }
        });
    }

    @Test
    void staleButtonCannotApproveAReplacementWithTheSameClientId() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            pairing.request(CLIENT, "First", "moz-extension://first");
            HighlighterTab panel = tab();
            try {
                JButton firstAllow = button(panel, "Allow");
                now.addAndGet(PairingService.PENDING_TIMEOUT_MS + 1);
                pairing.request(CLIENT, "Second", "moz-extension://second");
                firstAllow.doClick(0);
                assertNull(pairing.current());
                assertEquals("Second", pairing.pending().label());
                firstAllow.doClick(0);
                assertNull(pairing.current());
                button(panel, "Allow").doClick(0);
                assertEquals("moz-extension://second", pairing.current().origin());
            } finally {
                panel.stop();
            }
        });
    }

    private static JButton button(Container parent, String text) {
        for (var child : parent.getComponents()) {
            if (child instanceof JButton button && text.equals(button.getText())) return button;
            if (child instanceof Container container) {
                JButton found = button(container, text);
                if (found != null) return found;
            }
        }
        return null;
    }
}
