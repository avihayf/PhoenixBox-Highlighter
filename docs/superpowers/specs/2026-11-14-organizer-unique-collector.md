# Unique request collector design

Date: 2026-11-14

Source: [Create feature branch from main](codex://threads/01a1d8dd-9f86-7042-86b4-d65e68081398), read in full on 2026-11-14. Implementation repository: `PhoenixBox-Highlighter`; branch: `codex/organizer-unique-collector`, based on `main` at `5673271`.

## Confirmed requirements

- Add the feature to the Burp Highlighter.
- Require the user to enable collection and configure an exact domain or wildcard domain, such as `example.com` or `*.example.com`.
- On enable, collect matching requests already in Proxy HTTP history, then continuously collect new matching browser traffic.
- Copy one complete representative request into Organizer for each distinct request structure. Changing parameter values alone must not create another entry.
- **One entry overall across containers.** The user explicitly selected this in the current chat; Admin and User traffic share a deduplication index.

The details below are proposed implementation decisions that make those requirements executable. They are not additional requirements attributed to the source thread.

## Scope and controls

Add a bordered **Unique request collector** panel to the existing PhoenixBox tab. It contains a domain field, **Include root domain**, **Enable collection**, **Apply and rescan**, and **Stop collection**. Include root is available only for a wildcard and defaults to false. Apply and rescan is available while collection is running; editing text alone does not change the active scope.

Show the active domain, current state, history progress, requests added, duplicates skipped, opaque-body comparisons, failures, and a concise error when needed. While the history list is being fetched, show indeterminate progress; once fetched, show processed/total matching entries. Counters describe the current activation and remain visible after Stop. Do not count the same pending live request again merely because it gains a response.

Save the last successfully applied target and include-root setting in Burp project extension data. In a temporary project, Burp keeps that data in memory; cross-session persistence requires a saved project. Collection is off on every extension load, including a saved project reopen. A fresh project has an empty target. Invalid or corrupt saved settings fall back to this disabled default. Do not persist request bodies or an independent deduplication database.

Stop cancels the scan and future collection, retaining existing Organizer items. Re-enable seeds from Organizer again and rescans all matching history, including requests recorded while disabled. Applying a valid new scope while enabled starts a new activation and rescans. Invalid edits leave the current activation unchanged.

## Domain matching

- `example.com` matches only `example.com`, not `www.example.com`.
- `*.example.com` matches `a.example.com` and `a.b.example.com`; root inclusion is explicit.
- Normalize surrounding whitespace, DNS case, IDN names to ASCII using Java's STD3 rules, and one trailing DNS dot. Validate labels and total DNS length.
- Match the actual `HttpService.host()` with a label-boundary suffix check. Never use a substring check or resolve DNS.
- Reject empty input, bare `*`, embedded/multiple wildcards, URLs, ports, paths, credentials, IP literals, and empty labels. Single-label hostnames such as `localhost` are outside this domain-only first version.
- `badexample.com` and `example.com.attacker.test` never match `*.example.com`.

## Request identity

The key consists of:

```text
HTTP method + secure flag + normalized service host + effective port
+ exact path without query + body format + parameter structure
```

Keep method spelling, path case, percent encoding, repeated slashes, trailing slash, and literal path IDs unchanged. Normalize only the service hostname and effective HTTP/HTTPS default port. Different hosts, schemes, ports, methods, and exact paths remain distinct.

Parameter structure is a set, sorted into a deterministic representation. Ignore order, values, and repeated occurrences of the same name/location. Query and form fields use the names returned by Montoya, with their location recorded. Do not add a second percent-decoding pass. Name case remains significant. Cookies, authorization, ordinary headers, container identity, notes, highlights, and response content/status are excluded from comparison. The representative preserves them.

| Supported request content | Structural rule |
| --- | --- |
| Query string | Sorted unique query names, including empty values and bare flags |
| No body | An explicit empty-body format marker |
| `application/x-www-form-urlencoded` | Sorted unique body names, separate from query names |
| `application/json` and `application/*+json` | Full typed field paths, ignoring scalar values and scalar types |
| Other, malformed, encoded, or excessively deep body | Conservative opaque-body identity: media-type essence plus SHA-256 of the original body bytes |

Strip content-type parameters such as charset and multipart boundary from the media-type essence. Different JSON media types remain distinct. JSON traversal uses typed path segments so a literal key `user.id` differs from nested `user` → `id`, and a key `[]` differs from an array position. Include object/array markers, including empty containers. Array positions become an array-element marker; lengths, order, and scalar elements' values are ignored, while the union of field paths across object elements is retained. Scalar JSON roots of different values/types share a scalar-root marker. Reuse the existing `Json` parser and its depth limit of 32. Use the opaque fallback above a 1 MiB JSON body parsing limit, on parse failure, or with a non-identity Content-Encoding.

Opaque fallback is a deliberate first-version limit: multipart, XML, GraphQL text, binary bodies, and malformed JSON may produce multiple entries when body bytes differ. JSON object names must be unique within each object; duplicate names use opaque fallback so last-key-wins parsing cannot erase earlier structure. Use the parser's opt-in strict grammar entry point for fingerprinting; existing parser consumers retain their behavior. Do not incorrectly collapse these bodies into an empty parameter set. Count these comparisons and explain the limitation in UI help and the README. More body parsers and value-sensitive routing parameters are follow-up work.

Examples for the same host and method:

| Captures | Organizer result |
| --- | --- |
| `/test/?param=value`, `/test/?param=value1` | One |
| `/test/?a=1&b=2`, `/test/?b=9&a=8` | One |
| `/test/?a=1`, `/test/?a=1&a=2` | One |
| `/test/?a=1`, `/test/?a=1&b=2` | Two |
| `/users/123`, `/users/456` | Two |
| Same path, `id` in query versus in form body | Two |
| JSON `{"user":{"id":1}}`, `{"user":{"id":9}}` | One |
| JSON `{"user.id":1}`, `{"user":{"id":1}}` | Two |
| Same structure, different container/cookie/authorization | One |

## Capture, history, and Organizer

Use the existing HTTP handler's request/response callbacks, restricted to `ToolType.PROXY`. Feed the request after the Highlighter's existing header cleanup into the collector; use `HttpResponseReceived.initiatingRequest()` for response-bearing captures. Never issue network requests or alter continuation actions to implement collection. Repeater/Scanner/Intruder traffic and WebSocket messages are outside scope; an HTTP upgrade handshake can be collected as an HTTP request.

At enable, admit live events before taking the history snapshot. One dedicated scheduled worker owns indexing, history batches, live-event processing, and Organizer writes. Seed the index from existing matching Organizer items before any writes, then process matching history using `finalRequest()`, with its response and annotations when present. Inspect history newest first by timestamp, using ID only as a tie-breaker; do not assume API list order. Process at most 100 history entries per batch and allow live processing between batches.

The first successfully accepted capture for a key wins. Newest-first history is a preference within the scan, not a guarantee that it wins over concurrent live traffic. Never replace, delete, or edit an existing Organizer entry. New entries retain the selected capture's request values, headers, cookies, and available response; preserve annotations where the relevant API overload supports them.

For live traffic, pair request and response by the HTTP handler's message ID within the activation. Wait up to 2 seconds after observing a request for its response, then permit a request-only entry. A response arriving first can be processed immediately. A response arriving after a request-only copy cannot update that Organizer item and must not create a duplicate of the same structure. If Burp or another extension changed the request structure, its final response-associated request is a different key and may legitimately add an entry. Do not infer that handler message IDs and Proxy history IDs share a namespace.

Before each processing batch, merge current matching Organizer keys into the activation's index, so manual additions visible at that point are respected. Keep successfully sent keys in that index until the activation ends, even if an item is manually deleted. On the next enable, rebuild from current Organizer contents; a deleted entry can then be restored from history. Do not delete or repair pre-existing Organizer duplicates.

The API has no atomic compare-and-insert operation and exposes no Organizer item-update operation. The collector serializes its own writes, but cannot guarantee uniqueness against another writer adding the same structure between its index refresh and send. A currently executing Burp send may finish after Stop or a scope change; no further old-activation sends may begin.

## Lifecycle and failures

States: `DISABLED`, `INDEXING`, `SCANNING`, `COLLECTING`, `STOPPING`, `ERROR`, `CLOSED`. Publish immutable, lock-free status snapshots; Swing only reads snapshots and submits commands. All history, persistence, indexing, and Organizer operations run off the Swing and Proxy callback threads.

Each enable/apply/stop/unload advances an activation generation. Check that generation before admitting work, before each externally visible send, and after returning from a Burp call before publishing status. Close admission immediately on Stop/unload, clear queued work, and clean up asynchronously. Never hold a collector lock while invoking Burp APIs or block the Swing thread waiting for a worker. Preserve the existing listener-service and WebSocket shutdown behavior.

Bound live admission to **2,048 outstanding events/pending captures combined**, reserving capacity before scheduling work. A response replacing its pending request uses the same reservation. Use one worker, not a task/thread per request; service response deadlines in one recurring worker tick. If admission fills, stop with an explicit error and tell the user to enable again to recover requests still present in Proxy history. Do not silently discard while claiming to be collecting.

An unparseable individual request increments failures and does not abort unrelated captures; opaque-body fallback is not a failed request. Failure to seed/read Organizer, fetch history, or send to Organizer moves the activation to ERROR. After an uncertain send failure, do not blindly retry: the next enable rereads Organizer first. Logs contain operation/error summaries, not URLs with query values, headers, cookies, or bodies.

The collector must work without PhoenixBox pairing and remain available when pairing/control-server initialization fails. Keep startup/UI changes limited to sharing the existing PhoenixBox tab with the independent collector panel.

## Compatibility and validation

- Java 17; Montoya API 2026.2; JUnit Jupiter 5.14.3; Mockito 5.22.0.
- No new production dependency, no dependency upgrade, and no release-version bump for this feature implementation.
- No Firefox changes, new network endpoint, automatic enabling, or external request persistence.
- Unit tests cover domain boundaries, request identity, concurrency, failures, settings, and UI state; retain the complete existing regression suite.
- Verify with a local controlled HTTP target in Burp, including history before loading, concurrent traffic during backfill, request-only cases, reload, and pairing failure. Unit tests cannot establish Burp runtime ordering or actual Organizer copy behavior.

API evidence, checked against the cached 2026.2 source JAR as well as current documentation: [Proxy history and handlers](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/Proxy.html), [Organizer reads and sends](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/organizer/Organizer.html), [HTTP response source and initiating request](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpResponseReceived.html), [project and in-memory persistence](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/persistence/Persistence.html). The public Javadoc currently describes 2026.7; implementation must compile against the pinned 2026.2 dependency.
