package burp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.junit.jupiter.api.Assertions.*;

class DomainScopeTest {
    @Test void exactHostsAndWildcardsRespectLabelBoundaries() {
        assertTrue(DomainScope.parse(" EXAMPLE.com. ", false).matches("example.COM."));
        assertFalse(DomainScope.parse("example.com", false).matches("www.example.com"));
        DomainScope scope = DomainScope.parse("*.example.com", false);
        assertTrue(scope.matches("a.b.example.com"));
        assertFalse(scope.matches("example.com"));
        assertFalse(scope.matches("badexample.com"));
        assertFalse(scope.matches("example.com.attacker.test"));
        assertFalse(scope.matches(null));
        assertTrue(DomainScope.parse("*.example.com", true).matches("example.com"));
        assertFalse(DomainScope.parse("example.com", true).includeRoot());
    }

    @Test void internationalHostsUseTheSameCanonicalForm() {
        assertTrue(DomainScope.parse("bücher.example", false).matches("xn--bcher-kva.example"));
        assertEquals("*.xn--bcher-kva.example", DomainScope.parse("*.BÜCHER.example.", true).pattern());
    }

    @ParameterizedTest @ValueSource(strings = {"", "*", "https://example.com", "example.com:443",
            "foo.*.com", "*.*.example.com", "example..com", "example.com..", "localhost",
            "127.0.0.1", "::1", "*.127.0.0.1", "example.com/a", "user@example.com", "-a.com", "a_.com"})
    void rejectsNonDomainConfiguration(String input) {
        assertThrows(IllegalArgumentException.class, () -> DomainScope.parse(input, false));
    }

    @Test void rejectsOverlengthLabelsAndNames() {
        assertThrows(IllegalArgumentException.class, () -> DomainScope.parse("a".repeat(64) + ".com", false));
        assertThrows(IllegalArgumentException.class, () -> DomainScope.parse(("a".repeat(63) + ".").repeat(4), false));
    }
}
