package burp;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ControlServerTest {

    private static final String TOKEN = "secret-token";

    private final SyncService sync = new SyncService(
            new ListenerManager(new ListenerManagerTest.FakeOptions(ListenerConfigTest.export(ListenerConfigTest.USER_8080)),
                    new ListenerManagerTest.MapStore()),
            new ContainerRegistry(), new KnownNames(null),
            new AddressProbe() {
                @Override
                public Result probe(ListenerAddress address) {
                    return Result.FREE;
                }

                @Override
                public boolean answers(ListenerAddress address) {
                    return true;
                }
            },
            ListenerAddress.parse("127.0.0.1:8079"), System::currentTimeMillis);

    private final java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong(1_000);
    private final PairingService pairing = new PairingService(null, TOKEN, now::get);
    private final ControlServer.Handler handler = new ControlServer.Handler(pairing, sync);

    private static final String EXTENSION = "moz-extension://1b2c3d4e-0000-4000-8000-000000000001";
    private static final String CLIENT = "client-abcdefghijklmnop";

    private static ControlServer.Request request(String method, String path, String body, String... headers) {
        Map<String, String> map = new HashMap<>();
        for (int i = 0; i < headers.length; i += 2) {
            map.put(headers[i], headers[i + 1]);
        }
        return new ControlServer.Request(method, path, map, body);
    }

    private static final String PAIR_BODY = "{\"protocol\":2,\"firefox\":\"4.0.0\",\"client\":\"" + CLIENT + "\"}";
    private static final String SYNC_BODY = "{\"protocol\":2,\"firefox\":\"4.0.0\",\"preset\":{\"host\":\"127.0.0.1\",\"port\":8080},"
            + "\"containers\":[{\"id\":\"a\",\"name\":\"A\",\"color\":\"red\"}]}";

    @Test
    void servesStatusToAPairedCaller() {
        ControlServer.Response response = handler.handle(request("GET", "/v1/status", "",
                "authorization", "Bearer " + TOKEN, "origin", "moz-extension://1234"));

        assertEquals(200, response.status());
        assertTrue(response.body().contains("\"protocol\":2"), response.body());
    }

    @Test
    void syncsForAPairedCaller() {
        ControlServer.Response response = handler.handle(request("POST", "/v1/sync", SYNC_BODY,
                "authorization", "Bearer " + TOKEN, "content-type", "application/json"));

        assertEquals(200, response.status());
        assertTrue(response.body().contains("127.0.0.1:18080"), response.body());
    }

    @Test
    void resetBetweenAuthorizationAndDispatchCannotRestoreListeners() {
        Map<String, String> headers = new HashMap<>() {
            @Override
            public String getOrDefault(Object key, String fallback) {
                if ("content-type".equals(key)) {
                    pairing.revokeAll("replacement");
                    sync.releaseNow();
                }
                return super.getOrDefault(key, fallback);
            }
        };
        headers.put("authorization", "Bearer " + TOKEN);
        headers.put("content-type", "application/json");
        var response = handler.handle(new ControlServer.Request("POST", "/v1/sync", headers, SYNC_BODY));
        assertEquals(400, response.status());
        assertEquals(0, sync.listenerCount());
        assertEquals(401, syncRequest(SYNC_BODY).status());
    }

    @Test
    void refusesAWrongOrMissingToken() {
        assertEquals(401, handler.handle(request("POST", "/v1/sync", SYNC_BODY,
                "content-type", "application/json", "origin", EXTENSION)).status());
        assertEquals(401, handler.handle(request("POST", "/v1/sync", SYNC_BODY,
                "content-type", "application/json", "authorization", "Bearer nope")).status());
        assertEquals(0, sync.listenerCount());
        assertEquals(401, handler.handle(request("GET", "/v1/status", "")).status());
        assertEquals(401, handler.handle(request("GET", "/v1/status", "", "authorization", "Bearer nope")).status());
        assertEquals(401, handler.handle(request("GET", "/v1/status", "", "authorization", TOKEN)).status());
    }

    @Test
    void refusesWebPagesEvenWithTheToken() {
        ControlServer.Response response = handler.handle(request("POST", "/v1/sync", SYNC_BODY,
                "authorization", "Bearer " + TOKEN, "content-type", "application/json",
                "origin", "https://evil.example"));

        assertEquals(403, response.status());
    }

    @Test
    void refusesEveryPreflight() {
        assertEquals(405, handler.handle(request("OPTIONS", "/v1/sync", "",
                "origin", "https://evil.example", "authorization", "Bearer " + TOKEN)).status());
    }

    @Test
    void requiresJsonForSync() {
        assertEquals(415, handler.handle(request("POST", "/v1/sync", SYNC_BODY,
                "authorization", "Bearer " + TOKEN, "content-type", "text/plain")).status());
        assertEquals(400, handler.handle(request("POST", "/v1/sync", "{not json",
                "authorization", "Bearer " + TOKEN, "content-type", "application/json")).status());
        assertEquals(400, handler.handle(request("POST", "/v1/sync", "{\"protocol\":9}",
                "authorization", "Bearer " + TOKEN, "content-type", "application/json")).status());
    }

    @Test
    void answersUnknownPathsWithNotFound() {
        assertEquals(404, handler.handle(request("GET", "/", "", "authorization", "Bearer " + TOKEN)).status());
    }

    @Test
    void saysHelloOnlyToAFirefoxExtension() {
        ControlServer.Response hello = handler.handle(request("POST", "/v1/hello", "{}",
                "origin", EXTENSION, "content-type", "application/json"));
        assertEquals(200, hello.status());
        assertTrue(hello.body().contains("phoenixbox-highlighter"), hello.body());
        assertTrue(!hello.body().contains(TOKEN));

        // No Origin (a non-browser client, or a GET) and a web page's Origin are both refused.
        assertEquals(403, handler.handle(request("POST", "/v1/hello", "{}", "content-type", "application/json")).status());
        assertEquals(403, handler.handle(request("POST", "/v1/hello", "{}",
                "origin", "https://evil.example", "content-type", "application/json")).status());
    }

    @Test
    void rejectsOldClientsBeforePromptingOrChangingListeners() {
        for (String fields : List.of("", "\"protocol\":1,", "\"protocol\":2,",
                "\"protocol\":1,\"firefox\":\"4.0.0\",", "\"protocol\":2,\"firefox\":\"3.99.9\",",
                "\"protocol\":2,\"firefox\":\"4.invalid\",", "\"protocol\":2.1,\"firefox\":\"4.0.0\",")) {
            assertEquals(400, pair("{" + fields + "\"client\":\"" + CLIENT + "\"}", EXTENSION).status());
            String syncBody = "{" + fields + SYNC_BODY.substring(SYNC_BODY.indexOf("\"preset\""));
            assertEquals(400, syncRequest(syncBody).status());
        }
        assertNull(pairing.pending());
        assertEquals(0, sync.listenerCount());
        assertEquals(200, syncRequest(SYNC_BODY.replace("4.0.0", "5.1.0")).status());
        assertEquals(1, sync.listenerCount());
        assertEquals(400, syncRequest("{\"protocol\":1,\"release\":true}").status());
        assertEquals(400, syncRequest("{\"protocol\":2,\"firefox\":\"3.1.1\",\"release\":true}").status());
        assertEquals(1, sync.listenerCount());
        assertEquals(200, syncRequest("{\"protocol\":2,\"firefox\":\"4.0.0\",\"release\":true}").status());
        assertEquals(0, sync.listenerCount());
    }

    private ControlServer.Response syncRequest(String body) {
        return handler.handle(request("POST", "/v1/sync", body, "authorization", "Bearer " + TOKEN,
                "content-type", "application/json", "origin", EXTENSION));
    }

    @Test
    void pairsOnlyAfterTheUserAllowsItInBurp() {
        List<PairingService.Pending> prompts = new java.util.ArrayList<>();
        pairing.setPrompt(prompts::add);
        String body = "{\"protocol\":2,\"firefox\":\"4.0.0\",\"client\":\"" + CLIENT + "\",\"label\":\"Firefox (PhoenixBox 4.0.0)\"}";

        ControlServer.Response first = pair(body, EXTENSION);
        assertEquals(202, first.status());
        assertEquals(2L, Json.asObject(Json.parse(first.body())).get("protocol"));
        assertEquals(ContainerHighlighter.VERSION, Json.asObject(Json.parse(first.body())).get("jar"));
        assertEquals(1, prompts.size());
        assertEquals("Firefox (PhoenixBox 4.0.0)", prompts.get(0).label());

        // Asking again while waiting does not prompt again.
        assertEquals(202, pair(body, EXTENSION).status());
        assertEquals(1, prompts.size());

        pairing.decide(pairing.pending(), true);
        ControlServer.Response approved = pair(body, EXTENSION);
        assertEquals(200, approved.status());
        assertEquals(2L, Json.asObject(Json.parse(approved.body())).get("protocol"));
        assertEquals(ContainerHighlighter.VERSION, Json.asObject(Json.parse(approved.body())).get("jar"));
        String token = (String) Json.asObject(Json.parse(approved.body())).get("token");

        // The issued token works for the authenticated routes.
        assertEquals(200, handler.handle(request("GET", "/v1/status", "", "authorization", "Bearer " + token)).status());
        // The same client ID from another extension gets nothing.
        assertEquals(403, pair(body, "moz-extension://99999999-0000-4000-8000-000000000009").status());
    }

    @Test
    void refusesADeniedClientAndAQueueJumper() {
        pair(PAIR_BODY, EXTENSION);
        assertEquals(429, pair("{\"protocol\":2,\"firefox\":\"4.0.0\",\"client\":\"other-client-abcdefghij\"}", EXTENSION).status());

        pairing.decide(pairing.pending(), false);
        assertEquals(403, pair(PAIR_BODY, EXTENSION).status());
    }

    @Test
    void refusesPairingFromWebPagesAndBadBodies() {
        assertEquals(403, pair(PAIR_BODY, "https://evil.example").status());
        assertEquals(400, pair("{\"protocol\":2,\"firefox\":\"4.0.0\",\"client\":\"short\"}", EXTENSION).status());
        assertEquals(400, pair("not json", EXTENSION).status());
    }

    @Test
    void revokedTokensStopWorking() {
        pair(PAIR_BODY, EXTENSION);
        pairing.decide(pairing.pending(), true);
        String token = (String) Json.asObject(Json.parse(pair(PAIR_BODY, EXTENSION).body())).get("token");

        pairing.revoke(CLIENT);
        assertEquals(401, handler.handle(request("GET", "/v1/status", "", "authorization", "Bearer " + token)).status());

        pairing.revokeAll("a-brand-new-manual-token");
        assertEquals(401, handler.handle(request("GET", "/v1/status", "", "authorization", "Bearer " + TOKEN)).status());
    }

    private ControlServer.Response pair(String body, String origin) {
        return handler.handle(request("POST", "/v1/pair", body, "origin", origin, "content-type", "application/json"));
    }

    @Test
    void readsARequestOffTheWire() throws IOException {
        String raw = "POST /v1/sync?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                + "Content-Length: 2\r\n\r\n{}";

        ControlServer.Request request = ControlServer.read(stream(raw));

        assertEquals("POST", request.method());
        assertEquals("/v1/sync", request.path());
        assertEquals("application/json", request.headers().get("content-type"));
        assertEquals("{}", request.body());
    }

    @Test
    void refusesOversizedOrTruncatedRequests() throws IOException {
        assertNull(ControlServer.read(stream("GET / HTTP/1.1\r\n" + "X: y\r\n".repeat(2000) + "\r\n")));
        assertNull(ControlServer.read(stream("POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n")));
        assertNull(ControlServer.read(stream("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}")));
        assertNull(ControlServer.read(stream("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")));
        assertNull(ControlServer.read(stream("GARBAGE\r\n\r\n")));
        assertNull(ControlServer.read(stream("GET / HTTP/1.1\r\n")));
    }

    @Test
    void pairingStringCarriesHostPortAndToken() {
        assertEquals("phx2:127.0.0.1:8079:abc", Pairing.pairingString("127.0.0.1", 8079, "abc"));
        assertEquals("phx2:[::1]:8079:abc", Pairing.pairingString("::1", 8079, "abc"));
        assertTrue(Pairing.newToken().matches("[A-Za-z0-9_-]{43}"));
    }

    @Test
    void keepsControlOnLoopbackWhenProxyListenersAreExposed() {
        assertEquals("127.0.0.1", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.USER_8080))));
        assertEquals("127.0.0.1", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.specific("192.168.10.2", 8080)))));
        assertEquals("127.0.0.1", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.allInterfaces(8080)))));
        assertEquals("127.0.0.1", Pairing.bindHost(ListenerConfig.parse(ListenerConfigTest.export())));
        assertEquals("::1", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.specific("::1", 8080)))));
        assertEquals("::1", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.specific("0:0:0:0:0:0:0:1", 8080)))));
        assertEquals("127.0.0.2", Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.specific("127.0.0.2", 8080)))));
    }

    @Test
    void stoppingDoesNotInterruptAnAdmittedBurpImport() throws Exception {
        var importing = new java.util.concurrent.CountDownLatch(1);
        var resume = new java.util.concurrent.CountDownLatch(1);
        var interrupted = new java.util.concurrent.CompletableFuture<Boolean>();
        var options = new ListenerManagerTest.FakeOptions(ListenerConfigTest.export(ListenerConfigTest.USER_8080)) {
            @Override
            public void importListeners(String next) {
                importing.countDown();
                boolean wasInterrupted = false;
                try {
                    if (!resume.await(3, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("import timed out");
                } catch (InterruptedException e) {
                    wasInterrupted = true;
                    Thread.currentThread().interrupt();
                }
                interrupted.complete(wasInterrupted);
                super.importListeners(next);
            }
        };
        SyncService service = new SyncService(new ListenerManager(options, new ListenerManagerTest.MapStore()),
                new ContainerRegistry(), new KnownNames(null), new AddressAllocatorTest.FakeProbe(),
                ListenerAddress.parse("127.0.0.1:8079"), System::currentTimeMillis);
        ControlServer server = new ControlServer(new ControlServer.Handler(pairing, service), message -> { });
        int port;
        try (var reserve = new java.net.ServerSocket(0)) {
            port = reserve.getLocalPort();
        }
        server.start("127.0.0.1", port, port);
        try (var client = new java.net.Socket("127.0.0.1", port)) {
            String raw = "POST /v1/sync HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nAuthorization: Bearer " + TOKEN
                    + "\r\nContent-Type: application/json\r\nContent-Length: " + SYNC_BODY.length()
                    + "\r\n\r\n" + SYNC_BODY;
            client.getOutputStream().write(raw.getBytes(StandardCharsets.UTF_8));
            client.getOutputStream().flush();
            assertTrue(importing.await(3, java.util.concurrent.TimeUnit.SECONDS));
            server.stop();
            client.setSoTimeout(500);
            assertConnectionClosed(client);
            resume.countDown();
            assertFalse(interrupted.get(3, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            resume.countDown();
            server.stop();
        }
    }

    @Test
    void rebindsItsPortWhileOldConnectionsSitInTimeWait() throws Exception {
        // PhoenixBox's syncs leave the control port's connections in TIME_WAIT. A reload must get
        // the same port back, or the pairing string changes under the user.
        int port;
        try (java.net.ServerSocket old = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
             java.net.Socket client = new java.net.Socket(java.net.InetAddress.getLoopbackAddress(), old.getLocalPort())) {
            port = old.getLocalPort();
            try (java.net.Socket accepted = old.accept()) {
                accepted.getOutputStream().write(1);
            }
            client.getInputStream().read();
            client.getInputStream().read();
        }

        ControlServer server = new ControlServer(handler, message -> { });
        try {
            assertEquals(port, server.start("127.0.0.1", port, port));
        } finally {
            server.stop();
        }
    }

    @Test
    void skipsAPortSomethingElseAnswersOn() throws Exception {
        try (java.net.ServerSocket other = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            ControlServer server = new ControlServer(handler, message -> { });
            int port = other.getLocalPort();
            org.junit.jupiter.api.Assertions.assertThrows(IOException.class,
                    () -> server.start("127.0.0.1", port, port));
            server.stop();
        }
    }

    @Test
    void pairsAndSyncsOnLoopbackWhenBurpProxyUsesAllInterfaces() throws Exception {
        ControlServer server = new ControlServer(handler, message -> { });
        String host = Pairing.bindHost(ListenerConfig.parse(
                ListenerConfigTest.export(ListenerConfigTest.allInterfaces(8080))));
        int port = freePort();
        try {
            server.start(host, port, port);
            assertTrue(wireRequest(port, "/v1/pair", PAIR_BODY, "").startsWith("HTTP/1.1 202"));
            pairing.decide(pairing.pending(), true);
            String approved = wireRequest(port, "/v1/pair", PAIR_BODY, "");
            assertTrue(approved.startsWith("HTTP/1.1 200"), approved);
            String token = (String) Json.asObject(Json.parse(
                    approved.substring(approved.indexOf("\r\n\r\n") + 4))).get("token");
            String synced = wireRequest(port, "/v1/sync", SYNC_BODY, "Authorization: Bearer " + token + "\r\n");
            assertTrue(synced.startsWith("HTTP/1.1 200"), synced);
            assertTrue(synced.contains("127.0.0.1:18080"), synced);
        } finally {
            server.stop();
        }
    }

    private static String wireRequest(int port, String path, String body, String authorization) throws IOException {
        return post(port, path, body, "Host: 127.0.0.1:" + port + "\r\nOrigin: " + EXTENSION + "\r\n" + authorization);
    }

    @Test
    void matchesTheBoundLoopbackAddressAndPort() throws IOException {
        var ipv6 = java.net.InetAddress.getByName("::1");
        assertTrue(ControlServer.validHost("[::1]:8087", ipv6, 8087));
        assertTrue(ControlServer.validHost("[0:0:0:0:0:0:0:1]:8087", ipv6, 8087));
        assertFalse(ControlServer.validHost("127.0.0.1:8087", ipv6, 8087));
        var alternate = java.net.InetAddress.getByName("127.0.0.2");
        assertTrue(ControlServer.validHost("127.0.0.2:8079", alternate, 8079));
        assertFalse(ControlServer.validHost("127.0.0.1:8079", alternate, 8079));
        assertFalse(ControlServer.validHost("127.0.0.2", alternate, 8079));
    }

    @Test
    void rejectsDuplicateSecurityHeadersBeforeReadingTheBody() throws IOException {
        for (String name : List.of("Host", "Origin", "Authorization", "Content-Length", "Content-Type")) {
            String head = "POST /v1/sync HTTP/1.1\r\n" + name + ": 0\r\n"
                    + name.toLowerCase(java.util.Locale.ROOT) + ": 0\r\n\r\n";
            assertNull(ControlServer.read(new ByteArrayInputStream(head.getBytes(StandardCharsets.UTF_8))), name);
        }
    }

    @Test
    void checksHostBeforePairingOrSyncEvenWhenOriginIsAbsent() throws Exception {
        ControlServer server = new ControlServer(handler, message -> { });
        int port = freePort();
        String foreign = "Host: example.test:" + port + "\r\n";
        String auth = "Authorization: Bearer " + TOKEN + "\r\n";
        try {
            server.start("127.0.0.1", port, port);
            for (String host : List.of("", foreign, "Host: 127.0.0.1:1\r\n",
                    "Host: 127.0.0.1.example.test:" + port + "\r\n")) {
                String result = post(port, "/v1/sync", SYNC_BODY, host + auth);
                assertTrue(result.startsWith("HTTP/1.1 403"), result);
            }
            String pair = post(port, "/v1/pair", PAIR_BODY,
                    foreign + "Origin: " + EXTENSION + "\r\n");
            assertTrue(pair.startsWith("HTTP/1.1 403"), pair);
            assertNull(pairing.pending());
            assertEquals(0, sync.listenerCount());
            String local = post(port, "/v1/sync", SYNC_BODY, "Host: localhost:" + port + "\r\n" + auth);
            assertTrue(local.startsWith("HTTP/1.1 200"), local);
        } finally {
            server.stop();
        }
    }

    private static String post(int port, String path, String body, String headers) throws IOException {
        try (var client = new java.net.Socket("127.0.0.1", port)) {
            client.setSoTimeout(1_000);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            String head = "POST " + path + " HTTP/1.1\r\n" + headers
                    + "Content-Type: application/json\r\nContent-Length: " + bytes.length + "\r\n\r\n";
            client.getOutputStream().write(head.getBytes(StandardCharsets.UTF_8));
            client.getOutputStream().write(bytes);
            return new String(client.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void refusesWildcardControlBindings() throws Exception {
        ControlServer server = new ControlServer(handler, message -> { });
        int port = freePort();
        try {
            org.junit.jupiter.api.Assertions.assertThrows(IOException.class,
                    () -> server.start("0.0.0.0", port, port));
        } finally {
            server.stop();
        }
    }

    @Test
    void boundsUnauthenticatedConnectionsAndRecoversAfterOverload() throws Exception {
        ControlServer server = new ControlServer(handler, message -> { });
        int port = freePort();
        var clients = new java.util.ArrayList<java.net.Socket>();
        try {
            server.start("127.0.0.1", port, port);
            // Silent, unauthenticated callers occupy the workers and queue. Admission must
            // reject excess connections without waiting for the five-second read timeout.
            for (int i = 0; i < 64; i++) {
                clients.add(new java.net.Socket("127.0.0.1", port));
            }
            var excess = clients.get(clients.size() - 1);
            excess.setSoTimeout(500);
            assertConnectionClosed(excess);
            for (var client : clients) client.close();

            // Overload must not kill the accept loop: a normal authenticated client can recover.
            long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3);
            String response = "";
            while (System.nanoTime() < deadline && !response.startsWith("HTTP/1.1 200")) {
                try (var client = new java.net.Socket("127.0.0.1", port)) {
                    client.setSoTimeout(500);
                    String raw = "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:" + port
                            + "\r\nAuthorization: Bearer " + TOKEN + "\r\n\r\n";
                    client.getOutputStream().write(raw.getBytes(StandardCharsets.UTF_8));
                    response = new String(client.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                } catch (java.net.SocketException ignored) {
                    // Previously admitted, now closed sockets are still finishing.
                }
            }
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
        } finally {
            for (var client : clients) client.close();
            server.stop();
        }
    }

    @Test
    void stoppingClosesActiveAndQueuedSocketsImmediately() throws Exception {
        ControlServer server = new ControlServer(handler, message -> { });
        int port = freePort();
        var clients = new java.util.ArrayList<java.net.Socket>();
        try {
            server.start("127.0.0.1", port, port);
            for (int i = 0; i < 6; i++) {
                var client = new java.net.Socket("127.0.0.1", port);
                client.setSoTimeout(500);
                clients.add(client);
            }
            server.stop();
            for (var client : clients) assertConnectionClosed(client);
        } finally {
            for (var client : clients) client.close();
            server.stop();
        }
    }

    private static int freePort() throws IOException {
        try (var socket = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    private static void assertConnectionClosed(java.net.Socket socket) throws IOException {
        try {
            assertEquals(-1, socket.getInputStream().read(), "server must close the connection");
        } catch (java.net.SocketException reset) {
            // Closing a socket with unread client data may reset it instead of sending EOF.
        }
    }

    private static ByteArrayInputStream stream(String raw) {
        return new ByteArrayInputStream(raw.getBytes(StandardCharsets.ISO_8859_1));
    }
}
