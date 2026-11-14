package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import java.util.HashMap;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CollectorSettingsTest {
    @Test void settingsAreCanonicalAndProjectScoped() {
        Map<String, Object> values = new HashMap<>();
        PersistedObject project = mock(PersistedObject.class);
        when(project.getString(anyString())).thenAnswer(c -> values.get(c.getArgument(0)));
        when(project.getBoolean(anyString())).thenAnswer(c -> values.get(c.getArgument(0)));
        doAnswer(c -> { values.put(c.getArgument(0), c.getArgument(1)); return null; })
                .when(project).setString(anyString(), anyString());
        doAnswer(c -> { values.put(c.getArgument(0), c.getArgument(1)); return null; })
                .when(project).setBoolean(anyString(), anyBoolean());
        CollectorSettings settings = new CollectorSettings(project);
        assertEquals(new CollectorSettings.Config("", false), settings.load());
        settings.save(new CollectorSettings.Config(" *.EXAMPLE.com. ", true));
        assertEquals(new CollectorSettings.Config("*.example.com", true), settings.load());
        assertEquals(Map.of("organizerCollector.target", "*.example.com", "organizerCollector.includeRoot", true), values);
        values.remove("organizerCollector.includeRoot");
        assertFalse(settings.load().includeRoot());
        values.put("organizerCollector.target", "*");
        assertEquals(new CollectorSettings.Config("", false), settings.load());
        assertThrows(IllegalArgumentException.class, () -> settings.save(new CollectorSettings.Config("", false)));
    }
}
