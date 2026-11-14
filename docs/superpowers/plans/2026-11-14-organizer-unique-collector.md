# Unique request collector implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, domain-scoped collector that imports historical and live Proxy requests into Organizer once per request structure, ignoring supported parameter values across all containers.

**Architecture:** A single background collector merges historical captures, live HTTP callbacks, and existing Organizer contents through one structural fingerprint. A separate Swing panel controls it using project-backed settings and immutable status snapshots; startup and shutdown remain independent of PhoenixBox pairing.

**Tech Stack:** Java 17, Swing, Gradle wrapper, Montoya API 2026.2, existing `Json` parser, JUnit Jupiter 5.14.3, Mockito 5.22.0.

**Spec:** [Unique request collector design](../specs/2026-11-14-organizer-unique-collector.md). Read it before implementation; it distinguishes confirmed requirements from proposed defaults and documents body-format/API limits.

## Global Constraints

- Java 17; Montoya API 2026.2; JUnit Jupiter 5.14.3; Mockito 5.22.0.
- No new production dependency, no dependency upgrade, and no release-version bump for this feature implementation.
- No Firefox changes, new network endpoint, automatic enabling, or external request persistence.
- One entry overall across containers.
- Current branch: `codex/organizer-unique-collector`; do not create another branch or change unrelated work.
- Deliver planning documents only in the planning turn. The steps below describe subsequent implementation, not work already performed.

## Review Focus

1. A wildcard must reject sibling/suffix lookalikes after IDN and trailing-dot normalization — Task 1.
2. Literal JSON key punctuation, arrays, duplicate names, and opaque bodies must not create accidental key collisions — Task 2.
3. Enable/stop/scope-change/unload while indexing, copying, or waiting for a response must neither duplicate entries nor start stale writes — Tasks 4 and 6.
4. Organizer errors, writes that throw after taking effect, and full event admission must be visible and recover through reseeding — Task 4.
5. Pairing failure and a busy Burp UI must not make the collector unavailable or deadlock shutdown — Tasks 5 and 6.

---

## Repository map and decomposition

The current startup registers HTTP handlers in `ContainerHighlighter.initialize()`, then constructs the whole tab inside `startListenerService()`. `HighlighterTab` already uses a Swing timer and lock-free service snapshots. `KnownNames` demonstrates project persistence, and `HighlighterShutdownTest` exercises unload while Burp work is blocked. There is currently no Organizer integration.

| File | Change and responsibility |
| --- | --- |
| `src/main/java/burp/DomainScope.java` | New immutable validation and domain matching |
| `src/main/java/burp/RequestFingerprint.java` | New structural request key and JSON path traversal |
| `src/main/java/burp/CollectorSettings.java` | New project settings and `Config` record |
| `src/main/java/burp/OrganizerCollector.java` | New lifecycle, indexing, bounded live admission, history batches, and Organizer sends |
| `src/main/java/burp/OrganizerCollectorPanel.java` | New controls and status display |
| `src/main/java/burp/ContainerHighlighter.java` | Wire collector, forward cleaned Proxy callbacks, compose tab independently of pairing, coordinate unload |
| `src/main/java/burp/HighlighterTab.java` | Existing pairing panel only; update tab composition/lifecycle only if necessary |
| `src/test/java/burp/*Test.java` | New component tests and focused extensions to existing handler/shutdown tests |
| `README.md` | Feature usage, identity examples, supported body formats and limits |

All new production classes stay package-private under `burp`, following repository convention. Avoid changes to `Json`, listener allocation, or WebSocket logic. Keep runtime factories at the Montoya boundary and mock them where necessary; they cannot be used as ordinary constructors outside Burp.

### Task 1: Domain scope and project configuration

**Files:** Create `src/main/java/burp/DomainScope.java`, `src/main/java/burp/CollectorSettings.java`; create matching `DomainScopeTest.java` and `CollectorSettingsTest.java` under `src/test/java/burp/`.

**Interfaces:**

- `DomainScope.parse(String pattern, boolean includeRoot)` → `DomainScope`, throwing `IllegalArgumentException` for invalid input.
- `DomainScope.matches(String host)` → `boolean`; `DomainScope.pattern()` → canonical string; `DomainScope.includeRoot()` → boolean.
- `CollectorSettings.Config(String target, boolean includeRoot)` record; `Config.scope()` → `DomainScope`.
- `CollectorSettings(PersistedObject project)`; `load()` → `Config`; `save(Config config)` → `void`.
- Persist keys `organizerCollector.target` (string), `organizerCollector.includeRoot` (boolean). No enabled key. Default `new Config("", false)` is allowed to load but cannot start collection.

- [ ] **1. Write domain tests with these assertions:**

```java
assertTrue(DomainScope.parse(" EXAMPLE.com. ", false).matches("example.com"));
assertFalse(DomainScope.parse("example.com", false).matches("www.example.com"));
assertTrue(DomainScope.parse("*.example.com", false).matches("a.b.example.com"));
assertFalse(DomainScope.parse("*.example.com", false).matches("example.com"));
assertTrue(DomainScope.parse("*.example.com", true).matches("example.com"));
assertFalse(DomainScope.parse("*.example.com", true).matches("badexample.com"));
assertFalse(DomainScope.parse("*.example.com", true).matches("example.com.attacker.test"));
assertTrue(DomainScope.parse("bücher.example", false).matches("xn--bcher-kva.example"));
assertThrows(IllegalArgumentException.class, () -> DomainScope.parse("https://example.com", false));
```

Also parameterize rejection of `""`, `"*"`, `"foo.*.com"`, `"*.*.example.com"`, `"example.com:443"`, `"example..com"`, IP literals, a 64-character label, and an overlength hostname. Settings tests assert round-trip, missing boolean → false, corrupt settings → empty default, and no use of user preferences.

- [ ] **2. Run** `./gradlew test --tests burp.DomainScopeTest --tests burp.CollectorSettingsTest`; expect failure because the new types are absent.
- [ ] **3. Implement** the interfaces above with Java `IDN`, `Locale.ROOT`, explicit DNS-label validation, and project persistence. Normalize include-root to false for an exact target. Store only validated canonical values; catch invalid stored values on load.
- [ ] **4. Rerun** the command in step 2; expect all selected tests to pass.
- [ ] **5. Commit** only the four task files: `feat: add organizer collector scope and settings`.

### Task 2: Structural request fingerprint

**Files:** Create `src/main/java/burp/RequestFingerprint.java` and `src/test/java/burp/RequestFingerprintTest.java`.

**Interfaces:**

- `RequestFingerprint.from(HttpRequest request)` → immutable `RequestFingerprint`; malformed service/method/path throws `IllegalArgumentException` with a non-sensitive reason.
- `RequestFingerprint.opaqueBody()` → boolean, used for the fallback counter.
- Equality and hashing cover the full key in the spec. Internal typed JSON segments/parameter records are private implementation details; use record/list equality instead of delimiter-joined strings.
- Constants: `MAX_JSON_BYTES = 1_048_576`; reuse `Json.parse(String)` without weakening its depth limit.

- [ ] **1. Add parameterized tests** using mocked requests/services/parameters and real body strings. Define fixture helpers in this test for `queryRequest(String path, String... nameValuePairs)` and `jsonRequest(String body)`; all fixtures default to `GET https://example.com:443/test/` unless overridden. Assert:

```java
assertEquals(from(queryRequest("/test/", "param", "value")),
             from(queryRequest("/test/", "param", "value1")));
assertEquals(from(queryRequest("/test/", "a", "1", "b", "2")),
             from(queryRequest("/test/", "b", "9", "a", "8")));
assertNotEquals(from(queryRequest("/test/", "a", "1")),
                from(queryRequest("/test/", "a", "1", "b", "2")));
assertEquals(from(jsonRequest("{\"user\":{\"id\":1}}")),
             from(jsonRequest("{\"user\":{\"id\":9}}")));
assertNotEquals(from(jsonRequest("{\"user.id\":1}")),
                from(jsonRequest("{\"user\":{\"id\":1}}")));
```

Use a static import for `RequestFingerprint.from`. Also assert method/scheme/host/port/path differences, query versus form location, duplicated names, name case, cookie/header/container independence, scalar JSON type changes, empty containers, array order/length, heterogeneous arrays, literal array-marker keys, JSON media types, content-type parameters, malformed/deep/large JSON, non-identity content encoding, and opaque bodies with equal versus unequal bytes. Verify unsupported bodies use fallback, not the no-body key.

- [ ] **2. Run** `./gradlew test --tests burp.RequestFingerprintTest`; expect missing-type failure.
- [ ] **3. Implement** `from(HttpRequest)` using service/path APIs, Montoya URL/BODY parameter names, a set of typed JSON field paths, and Java `MessageDigest` SHA-256 for opaque bodies. Exclude COOKIE and all unsupported body parameter types from structural parsing; preserve the original request object. Wrap Montoya malformed-request failures as the declared invalid-fingerprint result.
- [ ] **4. Rerun** the selected tests; expect pass. Verify no tests require a running Burp or outbound HTTP calls.
- [ ] **5. Commit** the two task files: `feat: fingerprint organizer request structures`.

### Task 3: Historical import and Organizer deduplication

**Files:** Create `src/main/java/burp/OrganizerCollector.java` and `src/test/java/burp/OrganizerCollectorTest.java`.

**Interfaces:**

- Constructor: `OrganizerCollector(Proxy proxy, Organizer organizer, CollectorSettings settings, ScheduledExecutorService worker, LongSupplier nanoTime, Consumer<String> errorLog)`.
- `void start(CollectorSettings.Config config)`, `void stop()`, `void close()`, `Snapshot snapshot()`.
- `Phase` enum: `DISABLED`, `INDEXING`, `SCANNING`, `COLLECTING`, `STOPPING`, `ERROR`, `CLOSED`.
- `Snapshot` record: `(Phase phase, CollectorSettings.Config config, long generation, long historyProcessed, long historyTotal, long added, long duplicates, long opaqueComparisons, long failures, int pending, String message)`; `historyTotal = -1` while fetching.
- `start` validates synchronously, then publishes a new generation and schedules work; persistence/API calls remain on the worker. `snapshot` never takes a worker-held lock. `close` is terminal, nonblocking, and owns shutting down the supplied worker after cleanup.

- [ ] **1. Write tests** `historyImportsUniqueStructuresAndPreservesCapture`, `existingOrganizerEntrySuppressesImport`, `reEnableRebuildsIndex`, `historyUsesNewestFirst`, `malformedEntryDoesNotAbortScan`, and `historyCopiesRequestWithoutResponse`. With matching historical A(param=1), B(param=2), C(param+extra), and an out-of-scope row, assert two sends and untouched originals; seed an Organizer entry for A and assert only C is sent. Assert final-request selection, response/annotation propagation, sorted timestamps independent of list order, and no network API use.
- [ ] **2. Run** `./gradlew test --tests burp.OrganizerCollectorTest`; expect missing collector behavior to fail.
- [ ] **3. Implement** settings load in disabled state, activation/generation management, index seeding, newest-first filtered history retrieval, batches of 100, and a single compare/send path. Before each batch, merge current Organizer fingerprints. Add a key only after a successful send. Use `HttpRequestResponse.httpRequestResponse(request, response, annotations)` for response-bearing copies; use `Organizer.sendToOrganizer(HttpRequest)` for request-only copies. Keep failures and opaque comparisons separate. Preserve already-sent keys within the activation.
- [ ] **4. Rerun** selected tests; expect pass. Test API factories using static mocks, consistent with existing handler tests. Any test worker must be closed in `finally`/`AutoCloseable` cleanup.
- [ ] **5. Commit** the task files: `feat: import unique proxy history into organizer`.

### Task 4: Live capture, cancellation, and error recovery

**Files:** Extend `OrganizerCollector.java` and `OrganizerCollectorTest.java`.

**Interfaces:**

- `void observeRequest(int messageId, HttpRequest request, Annotations annotations)`.
- `void observeResponse(int messageId, HttpRequest request, HttpResponse response, Annotations annotations)`.
- Observers do a cheap scope check and bounded admission; they never parse parameters, read history, or write Organizer on the calling thread.
- Constants: `MAX_PENDING = 2048`, `RESPONSE_GRACE_MILLIS = 2000`, `TICK_MILLIS = 100`, `HISTORY_BATCH_SIZE = 100`.
- Reserve bounded capacity synchronously before adding an event; a response updates the existing `(generation, messageId)` reservation. Worker owns fingerprints and deadlines. Use a single coalesced drain/tick, not thousands of unbounded executor tasks. Scan continuations must permit live drains between batches.

- [ ] **1. Add deterministic tests** using latches and a controllable monotonic clock. `historyAndLiveOverlapSendsOnce` gates history fetch and delivers a duplicate live pair before resuming; assert one send. `responseWithinGraceUsesPair` advances to 1,999 ms and supplies a response; assert one paired send. `missingResponseFallsBackOnce` advances past 2,000 ms, then supplies a response; assert one request-only send for the unchanged key. Also test response-first events and a different final request structure.
- [ ] **2. Add race/failure tests**: Stop during blocked history/Organizer reads causes zero later sends; Stop during an admitted send permits that send to finish but no next send; invalid Apply leaves the generation untouched; valid Apply rejects queued old-generation work; CLOSED rejects Start; 2,049 outstanding unmatched requests cause ERROR without blocking callbacks. Simulate send-side-effect-then-throw and assert the next activation reseeds and avoids repeating it. Assert seed/read/send failures and persistence failures are visible, and logs contain no captured secrets.
- [ ] **3. Run** `./gradlew test --tests burp.OrganizerCollectorTest`; expect the new cases to fail.
- [ ] **4. Implement** bounded admission, request/response pairing, the single tick, activation fencing, and explicit ERROR/STOPPING behavior. Separate admission/send authorization from calls into Burp so no collector lock spans an API call. Recheck the generation after each call before status publication. Clearing an activation must release every pending reservation and retained capture. Never retry uncertain sends automatically.
- [ ] **5. Rerun** collector tests; expect pass. Add one batch-boundary test that makes a manual Organizer addition visible before the next batch and verifies it is skipped; document the unavoidable external-writer race in the spec/README.
- [ ] **6. Commit** the task files: `feat: collect live requests with cancellable organizer writes`.

### Task 5: Collector controls and independent startup

**Files:** Create `OrganizerCollectorPanel.java`, `OrganizerCollectorPanelTest.java`; modify `ContainerHighlighter.java`, and `HighlighterTab.java` only for focused composition/lifecycle changes. Add `OrganizerStartupTest.java` for wiring regressions.

**Interfaces:**

- `OrganizerCollectorPanel(OrganizerCollector collector)`; `void stop()` stops its Swing status timer.
- UI reads `collector.snapshot()`; Enable calls `start(new Config(fieldText, includeRoot))`; Apply does the same for a new activation; Stop calls `stop()`.
- Keep `HighlighterTab` as the existing pairing/listener panel. Register one outer PhoenixBox suite tab containing a `JTabbedPane` with **Connection** and **Organizer** children. Mount the collector panel before starting pairing work. Connection begins with a loading/status placeholder, then receives the existing panel or a readable failure state. Preserve the existing suite-tab name **PhoenixBox**.

- [ ] **1. Write EDT tests** asserting initially disabled collection, invalid target errors, wildcard-only root checkbox, persistence-backed fields, Apply using only validated text, Stop during scanning, retained counters, and correct state text. With blocked mocked history/Organizer work, an EDT sentinel must still complete. Assert help text explains query/form/JSON support and opaque fallback.
- [ ] **2. Write startup tests** asserting a single registered PhoenixBox suite tab, collector availability without pairing, and collector availability if listener-service initialization throws. Preserve the `connectToPhoenixBox=false` test seam: collector callback wiring may be tested through an injected/field mock without creating production background services. Cover ordinary constructor startup separately with mocked sockets/Burp UI.
- [ ] **3. Run** `./gradlew test --tests burp.OrganizerCollectorPanelTest --tests burp.OrganizerStartupTest`; expect missing UI/wiring behavior to fail.
- [ ] **4. Implement** the panel and focused startup split. Instantiate the collector with project extension data and one named daemon worker (`phoenixbox-organizer`). Construct/attach Swing components on the EDT; perform settings reads/startup work off it. Feed the initially loaded settings into the first snapshot. Keep the collector available if connection setup fails; theme the composed component. Stop both UI timers during unload on the EDT without waiting for it synchronously.
- [ ] **5. Rerun** the selected tests; expect pass. Confirm the existing pairing approval banner, manual pairing string, listeners table, and Unpair remain on Connection.
- [ ] **6. Commit** the task files: `feat: add organizer collection controls to phoenixbox`.

### Task 6: Hook Proxy traffic and prove safe unload

**Files:** Modify `ContainerHighlighter.java`, `ContainerHighlighterTest.java`, `HighlighterShutdownTest.java`; extend `OrganizerStartupTest.java` if needed.

**Interfaces:** Use Task 4's observers in `handleHttpRequestToBeSent(HttpRequestToBeSent)` and `handleHttpResponseReceived(HttpResponseReceived)`. Gate both with `toolSource().isFromTool(ToolType.PROXY)` and an available collector. Request observer receives the same cleaned request that the existing HTTP continuation action will forward; response observer receives `initiatingRequest()`, the response, and its annotations. Use the HTTP handler's `messageId()` for pairing only.

- [ ] **1. Add handler tests** asserting Proxy-only collection, unpaired header stripping before observation, paired pass-through, exact continuation-action arguments, original response preservation, and callback isolation if collector admission fails. Repeater and Scanner events cause zero collector observations. Collection must not depend on the container registry or pairing state.
- [ ] **2. Add shutdown tests** with history reads and Organizer sends blocked on latches, including a simulated Burp call waiting on the EDT. Assert unload returns while blocked, closes admission immediately, permits no new sends, releases queued captures, and eventually stops the collector worker after the admitted call returns. Keep existing listener and WebSocket cleanup assertions.
- [ ] **3. Run** `./gradlew test --tests burp.ContainerHighlighterTest --tests burp.HighlighterShutdownTest --tests burp.OrganizerStartupTest`; expect new integration assertions to fail.
- [ ] **4. Implement** callback forwarding without changing existing coloring/stripping/continuation behavior. Call collector `close()` immediately when unload begins, then retain existing asynchronous cleanup. Fence startup publication so a collector/UI created during unload cannot be left running. Do not run Organizer cleanup on the existing listener lease executor.
- [ ] **5. Rerun** the selected tests; expect pass.
- [ ] **6. Commit** the task files: `feat: wire proxy collection and safe extension unload`.

### Task 7: Documentation and acceptance verification

**Files:** Modify `README.md`; create `docs/superpowers/plans/2026-11-14-organizer-unique-collector-verification.md` during implementation to record results, JAR/version, and any unavailable checks.

- [ ] **1. Document** setup, exact/wildcard matching, global cross-container deduplication, query/form/JSON examples, first-accepted snapshots, request-only response behavior, Apply/Stop/re-enable/reload, error recovery, and opaque-body/external-writer limitations. Explain that traffic is copied without replay and that enabling can populate Organizer from a large existing history immediately.
- [ ] **2. Run once after integration** `./gradlew clean test jar`; expect BUILD SUCCESSFUL, all existing/new tests passing, and the versioned JAR in `build/libs/`. Run `git diff --check`; expect no whitespace errors. Record actual results rather than claiming checks in advance.
- [ ] **3. Exercise a controlled Burp acceptance scenario** using a local target and a configured test hostname: record traffic while disabled; enable and confirm one copy per key; browse concurrently during backfill; vary parameter values/order/names, path, method, and body; test two containers; compare copied request/response contents; test a timeout; prepopulate Organizer; Stop, browse, re-enable; switch scope; reload the JAR; test wildcard root and lookalikes; make pairing unavailable. Organizer counts and originals must match the spec. A request-only item may lack copied annotations due to the request-only API overload.
- [ ] **4. Exercise scale/cancellation** with a 100,000-entry mocked history and a large real Burp history when available. Verify bounded live reservations, prompt stop admission, no callback/EDT blocking on held API calls, and progress between batches. Record scan throughput and queue pressure; do not claim an API latency guarantee or add speculative optimization. If the real runtime check is unavailable, record it as pending and do not describe it as verified.
- [ ] **5. Review the final diff** against every confirmed requirement and all five Review Focus items. Confirm no unrelated behavior, version, dependency, or Firefox change. Resolve defects with focused regression tests, then rerun only affected checks plus the required final build if code changed.
- [ ] **6. Commit** documentation and verification results: `docs: explain unique organizer collection and validation`.

## Completion criteria

Implementation status (2026-11-14): Tasks 1–7 implemented and automatically verified; the checklists above retain the original execution instructions. Controlled real-Burp acceptance and real-history scale measurements remain pending. See [verification results](2026-11-14-organizer-unique-collector-verification.md) for evidence and final review follow-up.

The implementation is ready for review when confirmed requirements are mapped to passing automated tests, the full Gradle build passes, API/runtime limits are documented, and real Burp acceptance is either recorded with evidence or clearly identified as outstanding. Planning alone does not satisfy those implementation checks. No push, PR creation, release, or merge is included in this plan.

## Plan self-review

Confirmed requirements map to Tasks 1/5 (opt-in scope), 3 (all retained matching history), 4/6 (continuous Proxy collection), and 2/3/4 (value-independent, cross-container uniqueness). Settings/re-enable and Organizer preservation map to 1/3/5; failure and unload behavior to 4/6; usability and runtime validation to 5/7. Shared signatures and constants above are consistent across task boundaries. The response-update, unsupported-body, concurrent-Organizer-writer, and in-flight-stop limitations are explicit in the spec rather than hidden acceptance assumptions.
