package burp;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.organizer.Organizer;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/** One worker owns comparison and writes; the admission lock never spans a Burp call. */
final class OrganizerCollector implements AutoCloseable {
    static final int HISTORY_BATCH_SIZE = 100;
    enum Phase { DISABLED, INDEXING, SCANNING, COLLECTING, STOPPING, ERROR, CLOSED }
    record Snapshot(Phase phase, CollectorSettings.Config config, long generation,
                    long historyProcessed, long historyTotal, long added, long duplicates,
                    long opaqueComparisons, long failures, int pending, String message) { }
    private record Capture(HttpRequest request, HttpResponse response, Annotations annotations) { }

    private final Proxy proxy;
    private final Organizer organizer;
    private final CollectorSettings settings;
    private final ScheduledExecutorService worker;
    private final LongSupplier nanoTime;
    private final Consumer<String> errorLog;
    private final Object admission = new Object();
    private volatile Run active;
    private volatile Snapshot snapshot;
    private long generation;
    private boolean closed;
    private boolean sending;

    private static final class Run {
        final long generation;
        final CollectorSettings.Config config;
        final DomainScope scope;
        final Set<RequestFingerprint> seen = new HashSet<>();
        List<ProxyHttpRequestResponse> history = List.of();
        int position;
        long total = -1, added, duplicates, opaque, failures;
        Phase phase = Phase.INDEXING;
        Run(long generation, CollectorSettings.Config config) {
            this.generation = generation;
            this.config = config;
            scope = config.scope();
        }
    }

    OrganizerCollector(Proxy proxy, Organizer organizer, CollectorSettings settings,
                       ScheduledExecutorService worker, LongSupplier nanoTime, Consumer<String> errorLog) {
        this.proxy = proxy;
        this.organizer = organizer;
        this.settings = settings;
        this.worker = worker;
        this.nanoTime = nanoTime;
        this.errorLog = errorLog;
        snapshot = new Snapshot(Phase.DISABLED, settings.load(), 0, 0, 0, 0, 0, 0, 0, 0, "Collection is off.");
    }

    Snapshot snapshot() { return snapshot; }

    void start(CollectorSettings.Config config) {
        CollectorSettings.Config canonical = config.canonical();
        Run run;
        synchronized (admission) {
            if (closed) throw new IllegalStateException("Collector is closed.");
            run = new Run(++generation, canonical);
            active = run;
            publish(run, "Reading Organizer and Proxy history…");
        }
        submit(() -> guarded(run, () -> initialize(run)));
    }

    void stop() {
        synchronized (admission) {
            if (closed) return;
            active = null;
            ++generation;
            changePhase(sending ? Phase.STOPPING : Phase.DISABLED,
                    sending ? "Finishing an admitted Organizer copy…" : "Collection is off.");
        }
    }

    @Override public void close() {
        synchronized (admission) {
            if (closed) return;
            closed = true;
            active = null;
            ++generation;
            changePhase(Phase.CLOSED, "Collector unloaded.");
        }
        worker.shutdown();
    }

    private boolean current(Run run) { return active == run; }

    private void initialize(Run run) {
        settings.save(run.config);
        if (!current(run)) return;
        refreshIndex(run);
        if (!current(run)) return;
        List<ProxyHttpRequestResponse> rows = proxy.history();
        if (!current(run)) return;
        List<ProxyHttpRequestResponse> matching = new ArrayList<>();
        for (var row : rows) {
            if (!current(run)) return;
            try {
                if (run.scope.matches(row.finalRequest().httpService().host())) matching.add(row);
            } catch (RuntimeException e) { run.failures++; }
        }
        matching.sort(Comparator.comparing(ProxyHttpRequestResponse::time,
                Comparator.nullsLast(Comparator.reverseOrder())).thenComparing(
                        Comparator.comparingInt(ProxyHttpRequestResponse::id).reversed()));
        run.history = matching;
        run.total = matching.size();
        run.phase = Phase.SCANNING;
        publish(run, "Importing history…");
        batch(run);
    }

    private void refreshIndex(Run run) {
        var entries = organizer.items();
        for (var entry : entries) {
            if (!current(run)) return;
            try {
                HttpRequest request = entry.request();
                if (run.scope.matches(request.httpService().host())) run.seen.add(RequestFingerprint.from(request));
            } catch (RuntimeException e) {
                // A malformed existing entry must not prevent unrelated requests being collected.
            }
        }
    }

    private void batch(Run run) {
        if (!current(run)) return;
        refreshIndex(run);
        int end = Math.min(run.position + HISTORY_BATCH_SIZE, run.history.size());
        while (run.position < end && current(run)) {
            var row = run.history.get(run.position++);
            Capture capture;
            try {
                capture = new Capture(row.finalRequest(), row.hasResponse() ? row.response() : null, row.annotations());
            } catch (RuntimeException e) { run.failures++; continue; }
            copy(run, capture);
        }
        if (run.position == run.history.size()) {
            run.history = List.of();
            run.phase = Phase.COLLECTING;
        }
        publish(run, run.phase == Phase.COLLECTING ? "Collecting new Proxy traffic." : "Importing history…");
        if (current(run) && run.phase == Phase.SCANNING) submit(() -> guarded(run, () -> batch(run)));
    }

    private void copy(Run run, Capture capture) {
        if (!current(run)) return;
        RequestFingerprint key;
        try {
            if (!run.scope.matches(capture.request().httpService().host())) return;
            key = RequestFingerprint.from(capture.request());
        } catch (RuntimeException e) { run.failures++; return; }
        if (key.opaqueBody()) run.opaque++;
        if (run.seen.contains(key)) { run.duplicates++; return; }
        // This is the linearization point for a send. Stop cannot revoke an already admitted call.
        synchronized (admission) {
            if (!current(run)) return;
            sending = true;
        }
        boolean sent = false;
        try {
            if (capture.response() == null) organizer.sendToOrganizer(capture.request());
            else organizer.sendToOrganizer(HttpRequestResponse.httpRequestResponse(
                    capture.request(), capture.response(), capture.annotations()));
            sent = true;
            run.seen.add(key);
            run.added++;
        } finally {
            synchronized (admission) {
                sending = false;
                if (snapshot.phase() == Phase.STOPPING) {
                    if (sent) snapshot = new Snapshot(snapshot.phase(), snapshot.config(), snapshot.generation(),
                            snapshot.historyProcessed(), snapshot.historyTotal(), snapshot.added() + 1,
                            snapshot.duplicates(), snapshot.opaqueComparisons(), snapshot.failures(), 0, snapshot.message());
                    changePhase(Phase.DISABLED, "Collection is off.");
                }
            }
        }
    }

    private void guarded(Run run, Runnable action) {
        if (!current(run)) return;
        try { action.run(); }
        catch (RuntimeException e) {
            synchronized (admission) {
                if (!current(run)) return;
                run.failures++;
                publish(run, "Collection failed. Enable again to rescan retained Proxy history.");
                active = null;
                changePhase(Phase.ERROR, snapshot.message());
            }
            errorLog.accept("PhoenixBox Organizer: collection failed; enable again to rescan. (" + e.getClass().getSimpleName() + ")");
        }
    }

    private void submit(Runnable action) {
        try { worker.execute(action); }
        catch (RejectedExecutionException e) {
            synchronized (admission) { if (!closed) throw e; }
        }
    }

    private void publish(Run run, String message) {
        synchronized (admission) {
            if (!current(run)) return;
            snapshot = new Snapshot(run.phase, run.config, run.generation, run.position, run.total,
                    run.added, run.duplicates, run.opaque, run.failures, 0, message);
        }
    }

    private void changePhase(Phase phase, String message) {
        Snapshot old = snapshot;
        snapshot = new Snapshot(phase, old.config(), generation, old.historyProcessed(), old.historyTotal(),
                old.added(), old.duplicates(), old.opaqueComparisons(), old.failures(), 0, message);
    }
}
