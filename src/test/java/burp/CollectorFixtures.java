package burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import static org.mockito.Mockito.*;

final class CollectorFixtures {
    static HttpRequest request(String method, String host, boolean secure, int port, String path, String type, String body) {
        HttpRequest r = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn(host);
        when(service.secure()).thenReturn(secure);
        when(service.port()).thenReturn(port);
        when(r.httpService()).thenReturn(service);
        when(r.method()).thenReturn(method);
        when(r.pathWithoutQuery()).thenReturn(path);
        when(r.headerValue("Content-Type")).thenReturn(type);
        when(r.bodyToString()).thenReturn(body);
        ByteArray bytes = mock(ByteArray.class);
        byte[] raw = body.getBytes(StandardCharsets.UTF_8);
        when(bytes.length()).thenReturn(raw.length);
        when(bytes.getBytes()).thenReturn(raw);
        when(r.body()).thenReturn(bytes);
        when(r.parameters()).thenReturn(List.of());
        return r;
    }

    static HttpRequest query(String path, String... pairs) {
        HttpRequest r = request("GET", "example.com", true, 443, path, null, "");
        params(r, HttpParameterType.URL, pairs);
        return r;
    }

    static HttpRequest body(String type, String body) {
        return request("POST", "example.com", true, 443, "/test/", type, body);
    }

    static HttpRequest json(String body) { return body("application/json", body); }

    static void params(HttpRequest request, HttpParameterType type, String... pairs) {
        List<ParsedHttpParameter> params = new ArrayList<>(request.parameters());
        for (int i = 0; i < pairs.length; i += 2) {
            ParsedHttpParameter p = mock(ParsedHttpParameter.class);
            when(p.type()).thenReturn(type);
            when(p.name()).thenReturn(pairs[i]);
            when(p.value()).thenReturn(pairs[i + 1]);
            params.add(p);
        }
        when(request.parameters()).thenReturn(params);
    }
}
