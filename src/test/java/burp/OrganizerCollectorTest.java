package burp;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.organizer.Organizer;
import burp.api.montoya.organizer.OrganizerItem;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import org.junit.jupiter.api.Test;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.TimeUnit;
import static burp.CollectorFixtures.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OrganizerCollectorTest {
    static final CollectorSettings.Config CONFIG = new CollectorSettings.Config("example.com", false);

    @Test void matchingResponseDuringCopyAtCapacityReusesItsReservation() {
        try (Rig r = new Rig(); var factories = mockStatic(HttpRequestResponse.class)) {
            r.start();
            HttpRequest initial = query("/initial/");
            HttpRequest changed = query("/final/");
            HttpResponse response = mock(HttpResponse.class);
            HttpRequestResponse pair = mock(HttpRequestResponse.class);
            when(pair.request()).thenReturn(changed);
            factories.when(() -> HttpRequestResponse.httpRequestResponse(changed, response, null)).thenReturn(pair);
            r.collector.observeRequest(0, initial, null);
            r.clock.set(TimeUnit.SECONDS.toNanos(1));
            for (int i = 1; i < OrganizerCollector.MAX_PENDING; i++)
                r.collector.observeRequest(i, initial, null);
            doAnswer(invocation -> {
                r.collector.observeResponse(0, changed, response, null);
                assertEquals(OrganizerCollector.Phase.COLLECTING, r.collector.snapshot().phase());
                return null;
            }).when(r.organizer).sendToOrganizer(initial);
            r.clock.set(TimeUnit.SECONDS.toNanos(2));
            r.worker.pulse();
            assertEquals(OrganizerCollector.Phase.COLLECTING, r.collector.snapshot().phase());
            verify(r.organizer).sendToOrganizer(initial);
            verify(r.organizer).sendToOrganizer(pair);
            assertEquals(OrganizerCollector.MAX_PENDING - 1, r.collector.snapshot().pending());
        }
    }

    @Test void historyImportsUniqueStructuresAndPreservesCapture() {
        try (Rig r = new Rig()) {
            HttpRequest a = query("/test/", "param", "1");
            HttpRequest b = query("/test/", "param", "2");
            HttpRequest c = query("/test/", "param", "3", "extra", "4");
            HttpRequest outside = request("GET", "other.com", true, 443, "/", null, "");
            r.history.addAll(List.of(history(a, 1), history(b, 2), history(c, 3), history(outside, 4)));
            r.start();
            assertEquals(List.of(c, b), r.sent);
            assertEquals(2, r.collector.snapshot().added());
            assertEquals(1, r.collector.snapshot().duplicates());
            assertEquals(3, r.collector.snapshot().historyProcessed());
            verify(a, never()).withRemovedHeader(anyString());
        }
    }

    @Test void existingOrganizerEntrySuppressesImportAndReEnableRebuildsIndex() {
        try (Rig r = new Rig()) {
            HttpRequest a = query("/test/", "param", "1");
            HttpRequest b = query("/other/");
            r.history.addAll(List.of(history(a, 1), history(b, 2)));
            r.existing.add(item(query("/test/", "param", "9")));
            r.start();
            assertEquals(List.of(b), r.sent);
            r.collector.stop();
            r.start();
            assertEquals(List.of(b), r.sent);
            r.existing.clear();
            r.collector.stop();
            r.start();
            assertEquals(3, r.sent.size());
        }
    }

    @Test void finalRequestAndAvailableResponseAnnotationsAreCopied() {
        try (Rig r = new Rig(); var factories = mockStatic(HttpRequestResponse.class)) {
            HttpRequest request = query("/final/");
            var row = history(request, 1);
            HttpRequest original = query("/original/");
            when(row.request()).thenReturn(original);
            HttpResponse response = mock(HttpResponse.class);
            Annotations notes = mock(Annotations.class);
            when(row.response()).thenReturn(response);
            when(row.hasResponse()).thenReturn(true);
            when(row.annotations()).thenReturn(notes);
            HttpRequestResponse pair = mock(HttpRequestResponse.class);
            when(pair.request()).thenReturn(request);
            factories.when(() -> HttpRequestResponse.httpRequestResponse(request, response, notes)).thenReturn(pair);
            r.history.add(row);
            r.start();
            verify(r.organizer).sendToOrganizer(pair);
            assertEquals(List.of(request), r.sent);
        }
    }

    @Test void malformedEntryDoesNotAbortScanAndRequestOnlyEntriesAreCopied() {
        try (Rig r = new Rig()) {
            HttpRequest malformed = query("/");
            when(malformed.pathWithoutQuery()).thenThrow(new IllegalArgumentException("secret"));
            HttpRequest valid = query("/valid/");
            r.history.addAll(List.of(history(malformed, 2), history(valid, 1)));
            r.start();
            assertEquals(List.of(valid), r.sent);
            assertEquals(1, r.collector.snapshot().failures());
            assertEquals(OrganizerCollector.Phase.COLLECTING, r.collector.snapshot().phase());
        }
    }

    @Test void historyUsesTimestampNotApiOrderOrIds() {
        try (Rig r = new Rig()) {
            var old = history(query("/", "a", "1"), 9);
            var recent = history(query("/", "a", "2"), 1);
            ZonedDateTime newer = old.time().plusSeconds(1);
            when(recent.time()).thenReturn(newer);
            r.history.addAll(List.of(old, recent));
            r.start();
            assertEquals(List.of(recent.finalRequest()), r.sent);
        }
    }

    static ProxyHttpRequestResponse history(HttpRequest request, int id) {
        var row = mock(ProxyHttpRequestResponse.class);
        when(row.id()).thenReturn(id);
        when(row.time()).thenReturn(ZonedDateTime.parse("2026-11-14T00:00:00Z").plusSeconds(id));
        when(row.finalRequest()).thenReturn(request);
        when(row.request()).thenReturn(request);
        return row;
    }

    @Test void historyAndLiveOverlapSendsOnce() {
        try (Rig r = new Rig()) {
            HttpRequest request = query("/same/");
            r.history.add(history(request, 1));
            r.collector.start(CONFIG);
            r.collector.observeRequest(55, request, null);
            r.worker.drain();
            r.clock.set(TimeUnit.SECONDS.toNanos(3));
            r.worker.pulse();
            assertEquals(List.of(request), r.sent);
        }
    }

    @Test void responseWithinGraceUsesPairAndReleasesItsReservation() {
        try (Rig r = new Rig(); var factories = mockStatic(HttpRequestResponse.class)) {
            r.start();
            HttpRequest request = query("/live/");
            HttpResponse response = mock(HttpResponse.class);
            Annotations notes = mock(Annotations.class);
            HttpRequestResponse pair = mock(HttpRequestResponse.class);
            when(pair.request()).thenReturn(request);
            factories.when(() -> HttpRequestResponse.httpRequestResponse(request, response, notes)).thenReturn(pair);
            r.collector.observeRequest(1, request, notes);
            r.clock.set(TimeUnit.MILLISECONDS.toNanos(1999));
            r.worker.pulse();
            assertTrue(r.sent.isEmpty());
            r.collector.observeResponse(1, request, response, notes);
            r.worker.pulse();
            verify(r.organizer).sendToOrganizer(pair);
            assertEquals(0, r.collector.snapshot().pending());
            assertEquals(0, r.collector.snapshot().duplicates());
        }
    }

    @Test void missingResponseFallsBackOnceAndLateChangedStructureIsDistinct() {
        try (Rig r = new Rig(); var factories = mockStatic(HttpRequestResponse.class)) {
            r.start();
            HttpRequest request = query("/live/");
            r.collector.observeRequest(1, request, null);
            r.clock.set(TimeUnit.MILLISECONDS.toNanos(2000));
            r.worker.pulse();
            r.collector.observeResponse(1, request, mock(HttpResponse.class), null);
            r.worker.pulse();
            assertEquals(List.of(request), r.sent);
            HttpRequest changed = query("/live/", "new", "value");
            HttpResponse response = mock(HttpResponse.class);
            HttpRequestResponse pair = mock(HttpRequestResponse.class);
            when(pair.request()).thenReturn(changed);
            factories.when(() -> HttpRequestResponse.httpRequestResponse(changed, response, null)).thenReturn(pair);
            r.collector.observeResponse(2, changed, response, null);
            r.worker.pulse();
            assertEquals(List.of(request, changed), r.sent);
        }
    }

    @Test void invalidApplyKeepsActivationWhileValidApplyDropsOldWork() {
        try (Rig r = new Rig()) {
            r.start();
            long generation = r.collector.snapshot().generation();
            assertThrows(IllegalArgumentException.class, () -> r.collector.start(new CollectorSettings.Config("*", false)));
            assertEquals(generation, r.collector.snapshot().generation());
            r.collector.observeRequest(1, query("/old/"), null);
            r.collector.start(new CollectorSettings.Config("other.com", false));
            r.clock.set(TimeUnit.SECONDS.toNanos(3));
            r.worker.drain();
            r.worker.pulse();
            assertTrue(r.sent.isEmpty());
            r.collector.close();
            assertThrows(IllegalStateException.class, () -> r.collector.start(CONFIG));
        }
    }

    @Test void stopDuringHistoryAndIndexReadsPreventsSubsequentWrites() {
        for (boolean index : new boolean[]{true, false}) {
            try (Rig r = new Rig()) {
                var row = history(query("/"), 1);
                if (index) when(r.organizer.items()).thenAnswer(c -> { r.collector.stop(); return List.of(); });
                else when(r.proxy.history()).thenAnswer(c -> { r.collector.stop(); return List.of(row); });
                r.start();
                assertTrue(r.sent.isEmpty());
                assertEquals(OrganizerCollector.Phase.DISABLED, r.collector.snapshot().phase());
            }
        }
    }

    @Test void stopDuringSendAllowsOnlyAdmittedCopyToFinish() {
        try (Rig r = new Rig()) {
            r.history.addAll(List.of(history(query("/a"), 1), history(query("/b"), 2)));
            doAnswer(c -> { r.collector.stop(); r.sent(c.getArgument(0)); return null; })
                    .when(r.organizer).sendToOrganizer(any(HttpRequest.class));
            r.start();
            assertEquals(1, r.sent.size());
            assertEquals(1, r.collector.snapshot().added());
            assertEquals(OrganizerCollector.Phase.DISABLED, r.collector.snapshot().phase());
        }
    }

    @Test void admissionOverflowStopsVisiblyWithoutQueuingThousandsOfTasks() {
        try (Rig r = new Rig()) {
            r.collector.start(CONFIG);
            HttpRequest request = query("/pending/");
            for (int i = 0; i < 2049; i++) r.collector.observeRequest(i, request, null);
            assertEquals(OrganizerCollector.Phase.ERROR, r.collector.snapshot().phase());
            assertEquals(0, r.collector.snapshot().pending());
            assertTrue(r.worker.tasks.size() < 10);
            r.worker.drain();
            assertTrue(r.sent.isEmpty());
            assertFalse(r.errors.isEmpty());
        }
    }

    @Test void uncertainSendFailureIsNotRetriedUntilOrganizerIsReseeded() {
        try (Rig r = new Rig()) {
            HttpRequest request = query("/secret/", "password", "secret");
            r.history.add(history(request, 1));
            doAnswer(c -> { r.sent(c.getArgument(0)); throw new IllegalStateException("secret"); })
                    .when(r.organizer).sendToOrganizer(any(HttpRequest.class));
            r.start();
            assertEquals(OrganizerCollector.Phase.ERROR, r.collector.snapshot().phase());
            assertFalse(r.errors.toString().contains("secret"));
            r.start();
            assertEquals(1, r.sent.size());
            assertEquals(OrganizerCollector.Phase.COLLECTING, r.collector.snapshot().phase());
        }
    }

    @Test void seedHistoryAndPersistenceFailuresAreVisible() {
        for (int stage = 0; stage < 3; stage++) {
            try (Rig r = new Rig()) {
                if (stage == 0) when(r.organizer.items()).thenThrow(new IllegalStateException("secret"));
                if (stage == 1) when(r.proxy.history()).thenThrow(new IllegalStateException("secret"));
                if (stage == 2) doThrow(new IllegalStateException("secret")).when(r.project).setString(anyString(), anyString());
                r.start();
                assertEquals(OrganizerCollector.Phase.ERROR, r.collector.snapshot().phase());
                assertTrue(r.sent.isEmpty());
                assertFalse(r.errors.toString().contains("secret"));
            }
        }
    }

    @Test void manualOrganizerAdditionAtNextBatchIsRespected() {
        try (Rig r = new Rig()) {
            var recent = history(query("/recent/"), 2);
            HttpRequest old = query("/old/");
            r.history.add(history(old, 1));
            for (int i = 0; i < 100; i++) r.history.add(recent);
            r.collector.start(CONFIG);
            r.worker.tasks.remove().run();
            r.existing.add(item(old));
            r.worker.drain();
            assertEquals(1, r.sent.size());
            assertEquals(101, r.collector.snapshot().historyProcessed());
        }
    }

    @Test void hundredThousandHistoryRowsAreBatchedAndDeduplicated() {
        try (Rig r = new Rig()) {
            // Lightweight API doubles avoid retaining millions of Mockito invocation records.
            var service = (burp.api.montoya.http.HttpService) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class[]{burp.api.montoya.http.HttpService.class},
                    (p, m, args) -> switch (m.getName()) {
                        case "host" -> "example.com";
                        case "port" -> 443;
                        case "secure" -> true;
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
            var empty = (burp.api.montoya.core.ByteArray) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class[]{burp.api.montoya.core.ByteArray.class},
                    (p, m, args) -> switch (m.getName()) {
                        case "length" -> 0;
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
            var request = (HttpRequest) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class[]{HttpRequest.class},
                    (p, m, args) -> switch (m.getName()) {
                        case "httpService" -> service;
                        case "method" -> "GET";
                        case "pathWithoutQuery" -> "/same/";
                        case "parameters" -> List.of();
                        case "headerValue" -> null;
                        case "body" -> empty;
                        case "toString" -> "scale fixture";
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
            var timestamp = ZonedDateTime.parse("2026-11-14T00:00:00Z");
            var row = (ProxyHttpRequestResponse) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class[]{ProxyHttpRequestResponse.class},
                    (p, m, args) -> switch (m.getName()) {
                        case "finalRequest" -> request;
                        case "id" -> 1;
                        case "time" -> timestamp;
                        case "hasResponse" -> false;
                        case "annotations" -> null;
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
            r.history.addAll(java.util.Collections.nCopies(100_000, row));
            r.collector.start(CONFIG);
            r.worker.tasks.remove().run();
            assertEquals(100, r.collector.snapshot().historyProcessed());
            assertEquals(OrganizerCollector.Phase.SCANNING, r.collector.snapshot().phase());
            assertEquals(1, r.worker.tasks.size());
            r.worker.drain();
            assertEquals(100_000, r.collector.snapshot().historyProcessed());
            assertEquals(1, r.collector.snapshot().added());
            assertEquals(99_999, r.collector.snapshot().duplicates());
        }
    }

    static OrganizerItem item(HttpRequest request) {
        OrganizerItem item = mock(OrganizerItem.class);
        when(item.request()).thenReturn(request);
        return item;
    }

    static final class Rig implements AutoCloseable {
        final Proxy proxy = mock(Proxy.class);
        final Organizer organizer = mock(Organizer.class);
        final PersistedObject project = mock(PersistedObject.class);
        final CollectorScheduler worker = new CollectorScheduler();
        final AtomicLong clock = new AtomicLong();
        final List<ProxyHttpRequestResponse> history = new ArrayList<>();
        final List<OrganizerItem> existing = new ArrayList<>();
        final List<HttpRequest> sent = new ArrayList<>();
        final List<String> errors = new ArrayList<>();
        final OrganizerCollector collector;
        Rig() {
            when(proxy.history()).thenAnswer(c -> new ArrayList<>(history));
            when(organizer.items()).thenAnswer(c -> new ArrayList<>(existing));
            doAnswer(c -> { sent(c.getArgument(0)); return null; }).when(organizer).sendToOrganizer(any(HttpRequest.class));
            doAnswer(c -> { sent(((HttpRequestResponse)c.getArgument(0)).request()); return null; })
                    .when(organizer).sendToOrganizer(any(HttpRequestResponse.class));
            collector = new OrganizerCollector(proxy, organizer, new CollectorSettings(project), worker, clock::get, errors::add);
        }
        void sent(HttpRequest request) { sent.add(request); existing.add(item(request)); }
        void start() { collector.start(CONFIG); worker.drain(); }
        public void close() { collector.close(); worker.drain(); worker.shutdownNow(); }
    }
}
