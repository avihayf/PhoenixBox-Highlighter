package burp;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Structural identity only. Values and authentication data are never retained in the index. */
record RequestFingerprint(String method, boolean secure, String host, int port, String path,
                          String format, Set<Field> fields, String opaqueHash) {
    static final int MAX_JSON_BYTES = 1_048_576;
    private record Segment(String kind, String name) { }
    record Field(String location, List<Segment> path, String kind) { }

    boolean opaqueBody() { return opaqueHash != null; }

    static RequestFingerprint from(HttpRequest request) {
        try {
            var service = request.httpService();
            String host = DomainScope.normalize(service.host());
            String method = request.method();
            String path = request.pathWithoutQuery();
            int port = service.port() == -1 ? (service.secure() ? 443 : 80) : service.port();
            if (method == null || method.isBlank() || path == null || path.isEmpty() || port < 1 || port > 65535) {
                throw new IllegalArgumentException();
            }
            Set<Field> fields = new HashSet<>();
            addParams(request, HttpParameterType.URL, "query", fields);
            String type = request.headerValue("Content-Type");
            String media = type == null ? "application/octet-stream" : type.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
            String encoding = request.headerValue("Content-Encoding");
            boolean encoded = encoding != null && !encoding.isBlank() && !encoding.trim().equalsIgnoreCase("identity");
            int length = request.body().length();
            String format = length == 0 ? "empty" : media;
            String opaque = null;
            if (length > 0) {
                if (!encoded && media.equals("application/x-www-form-urlencoded")) {
                    addParams(request, HttpParameterType.BODY, "form", fields);
                } else if (!encoded && length <= MAX_JSON_BYTES &&
                        (media.equals("application/json") || media.startsWith("application/") && media.endsWith("+json"))) {
                    try {
                        walk(Json.parseStrict(request.bodyToString()), List.of(), fields);
                    } catch (IllegalArgumentException e) {
                        opaque = digest(request);
                    }
                } else {
                    opaque = digest(request);
                }
            }
            return new RequestFingerprint(method, service.secure(), host, port, path, format, Set.copyOf(fields), opaque);
        } catch (RuntimeException e) {
            // Burp's exceptions can contain raw request data. Never propagate it into UI/logs.
            throw new IllegalArgumentException("Cannot read this request's structure.");
        }
    }

    private static void addParams(HttpRequest request, HttpParameterType type, String location, Set<Field> fields) {
        for (var parameter : request.parameters()) {
            if (parameter.type() == type) {
                fields.add(new Field(location, List.of(new Segment("name", parameter.name())), "scalar"));
            }
        }
    }

    private static void walk(Object value, List<Segment> path, Set<Field> fields) {
        if (value instanceof Map<?, ?> map) {
            fields.add(new Field("json", path, "object"));
            for (var entry : map.entrySet()) {
                walk(entry.getValue(), child(path, new Segment("name", (String) entry.getKey())), fields);
            }
        } else if (value instanceof List<?> list) {
            fields.add(new Field("json", path, "array"));
            List<Segment> element = child(path, new Segment("element", ""));
            for (Object item : list) {
                // Scalar elements have no field names; neither their values nor their count matter.
                if (item instanceof Map<?, ?> || item instanceof List<?>) walk(item, element, fields);
            }
        } else {
            fields.add(new Field("json", path, "scalar"));
        }
    }

    private static List<Segment> child(List<Segment> path, Segment segment) {
        List<Segment> result = new ArrayList<>(path);
        result.add(segment);
        return List.copyOf(result);
    }

    private static String digest(HttpRequest request) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(request.body().getBytes()));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
