package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import javax.swing.*;
import java.awt.Component;
import java.lang.reflect.Field;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OrganizerStartupTest {
    @Test void pairingFailureStillRegistersOneTabWithDisabledCollector() throws Exception {
        MontoyaApi api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
        when(api.burpSuite().exportProjectOptionsAsJson(ListenerConfig.PATH)).thenThrow(new IllegalStateException("pairing unavailable"));
        ContainerHighlighter extension = new ContainerHighlighter();
        try {
            extension.initialize(api);
            SwingUtilities.invokeAndWait(() -> {});
            ArgumentCaptor<Component> tab = ArgumentCaptor.forClass(Component.class);
            verify(api.userInterface(), times(1)).registerSuiteTab(eq("PhoenixBox"), tab.capture());
            JTabbedPane tabs = (JTabbedPane) tab.getValue();
            assertEquals("Connection", tabs.getTitleAt(0));
            assertEquals("Organizer", tabs.getTitleAt(1));
            assertInstanceOf(OrganizerCollectorPanel.class, tabs.getComponentAt(1));
            OrganizerCollector collector = (OrganizerCollector) field(extension, "collector");
            assertEquals(OrganizerCollector.Phase.DISABLED, collector.snapshot().phase());
            verify(api.organizer(), never()).items();
        } finally {
            var unloading = ArgumentCaptor.forClass(ExtensionUnloadingHandler.class);
            verify(api.extension()).registerUnloadingHandler(unloading.capture());
            unloading.getValue().extensionUnloaded();
            assertTrue(((ScheduledExecutorService)field(extension, "leaseTimer")).awaitTermination(3, TimeUnit.SECONDS));
            SwingUtilities.invokeAndWait(() -> {});
        }
    }

    static Object field(Object owner, String name) throws Exception {
        Field field = owner.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(owner);
    }
}
