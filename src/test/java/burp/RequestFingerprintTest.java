package burp;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import static burp.CollectorFixtures.*;
import static burp.RequestFingerprint.from;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RequestFingerprintTest {
    @ParameterizedTest
    @ValueSource(strings = {"{\"a\":{\"x\":1},\"a\":0}", "{\"a\":null,\"a\":0}",
            "{\"a\":0,\"\\u0061\":1}", "{\"outer\":{\"a\":[],\"a\":0}}"})
    void duplicateJsonNamesUseOpaqueComparison(String raw) {
        assertTrue(from(json(raw)).opaqueBody());
        assertNotEquals(from(json(raw)), from(json("{\"a\":0}")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"a\":01}", "{\"a\":1.}", "{\"a\":-.1}", "{\"a\":-01}",
            "{\"a\":\u000b1}", "{\"a\":1}\u2003", "{\"a\":\"\\u+041\"}"})
    void malformedJsonGrammarUsesOpaqueComparison(String raw) {
        assertTrue(from(json(raw)).opaqueBody());
        assertNotEquals(from(json(raw)), from(json("{\"a\":1}")));
    }

    @Test void strictJsonStillAcceptsValidNumbersWhitespaceAndRepeatedNamesInDifferentObjects() {
        assertFalse(from(json(" \t\r\n{\"a\":-0.1e+2,\"b\":[{\"id\":1},{\"id\":2}]} ")).opaqueBody());
    }

    @Test void queryValuesOrderingAndRepeatedNamesAreIgnored() {
        assertEquals(from(query("/test/", "param", "value")), from(query("/test/", "param", "value1")));
        assertEquals(from(query("/test/", "a", "1", "b", "2")), from(query("/test/", "b", "9", "a", "8")));
        assertEquals(from(query("/test/", "a", "1")), from(query("/test/", "a", "1", "a", "2")));
        assertNotEquals(from(query("/test/", "a", "1")), from(query("/test/", "a", "1", "b", "2")));
        assertNotEquals(from(query("/test/", "a", "1")), from(query("/test/", "A", "1")));
        assertEquals(from(query("/test/", "flag", "")), from(query("/test/", "flag", "yes")));
    }

    @Test void identityKeepsServiceMethodAndExactPath() {
        var base = from(query("/test/"));
        assertEquals(base, from(request("GET", "EXAMPLE.com.", true, -1, "/test/", null, "")));
        for (String path : new String[]{"/test", "/Test/", "/test//", "/%74est/", "/users/123", "/users/456"})
            assertNotEquals(base, from(query(path)));
        assertNotEquals(base, from(request("POST", "example.com", true, 443, "/test/", null, "")));
        assertNotEquals(base, from(request("GET", "a.example.com", true, 443, "/test/", null, "")));
        assertNotEquals(base, from(request("GET", "example.com", false, 443, "/test/", null, "")));
        assertNotEquals(base, from(request("GET", "example.com", true, 8443, "/test/", null, "")));
    }

    @Test void formsAndQueryHaveSeparateLocationsButCookiesAreIgnored() {
        HttpRequest a = body("application/x-www-form-urlencoded", "id=1");
        HttpRequest b = body("application/x-www-form-urlencoded; charset=UTF-8", "id=9");
        params(a, HttpParameterType.BODY, "id", "1");
        params(b, HttpParameterType.BODY, "id", "9");
        params(b, HttpParameterType.COOKIE, "session", "secret");
        when(b.headerValue("Authorization")).thenReturn("secret");
        assertEquals(from(a), from(b));
        HttpRequest query = body("application/x-www-form-urlencoded", "unused");
        params(query, HttpParameterType.URL, "id", "1");
        assertNotEquals(from(a), from(query));
    }

    @ParameterizedTest @CsvSource(delimiter = '|', value = {
            "{\"user\":{\"id\":1}}|{\"user\":{\"id\":9}}",
            "{\"a\":1,\"b\":true}|{\"b\":null,\"a\":\"new\"}",
            "{\"a\":[1,2]}|{\"a\":[9]}",
            "[{\"id\":1},{\"name\":\"x\"}]|[{\"name\":false},{\"id\":2}]",
            "1|false", "null|\"hello\""
    })
    void jsonValuesScalarTypesAndArrayOrderDoNotAffectKey(String a, String b) {
        assertEquals(from(json(a)), from(json(b)));
    }

    @ParameterizedTest @CsvSource(delimiter = '|', value = {
            "{\"user.id\":1}|{\"user\":{\"id\":1}}",
            "{\"a\":{}}|{\"a\":[]}", "{}|[]",
            "{\"a\":[{\"id\":1}]}|{\"a\":[{\"name\":1}]}",
            "{\"a\":{\"[]\":1}}|{\"a\":[1]}", "{\"a\":{}}|{}"
    })
    void jsonPathsAndContainerShapesCannotCollide(String a, String b) {
        assertNotEquals(from(json(a)), from(json(b)));
    }

    @Test void jsonFormatsAreDistinctAndParametersOfContentTypeAreIgnored() {
        assertEquals(from(json("{\"id\":1}")), from(body("Application/JSON; charset=utf-8", "{\"id\":2}")));
        assertNotEquals(from(json("{\"id\":1}")), from(body("application/problem+json", "{\"id\":1}")));
        assertFalse(from(body("application/problem+json", "{\"id\":1}")).opaqueBody());
    }

    @Test void opaqueAndUnsafeToParseBodiesUseOriginalBytes() {
        for (HttpRequest r : new HttpRequest[]{body("application/xml", "<id>1</id>"),
                body("multipart/form-data; boundary=x", "raw"), json("{bad"),
                json("[".repeat(34) + "0" + "]".repeat(34)), json(" ".repeat(1_048_576) + "0")}) {
            assertTrue(from(r).opaqueBody());
        }
        assertNotEquals(from(body("application/xml", "<id>1</id>")), from(body("application/xml", "<id>2</id>")));
        assertEquals(from(body("text/plain", "same")), from(body("text/plain", "same")));
        HttpRequest encoded = json("{}");
        when(encoded.headerValue("Content-Encoding")).thenReturn("gzip");
        assertTrue(from(encoded).opaqueBody());
        assertNotEquals(from(encoded), from(json("{}")));
        assertNotEquals(from(json("{bad")), from(body("application/json", "")));
    }

    @Test void malformedRequestsAreRejectedWithoutEchoingValues() {
        HttpRequest r = query("/test/");
        when(r.pathWithoutQuery()).thenThrow(new IllegalStateException("secret"));
        assertFalse(assertThrows(IllegalArgumentException.class, () -> from(r)).getMessage().contains("secret"));
    }
}
