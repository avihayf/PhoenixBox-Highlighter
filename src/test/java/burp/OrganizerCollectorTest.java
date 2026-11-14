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
import static burp.CollectorFixtures.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OrganizerCollectorTest {
    static final CollectorSettings.Config CONFIG = new CollectorSettings.Config("example.com", false);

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
