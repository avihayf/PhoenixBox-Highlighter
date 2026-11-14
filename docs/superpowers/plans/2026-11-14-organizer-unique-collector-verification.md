# Unique Organizer collector verification

Date: 2026-11-14. Branch: `codex/organizer-unique-collector`; base: `5673271`.

## Automated evidence

- `JAVA_HOME='/Applications/Android Studio.app/Contents/jbr/Contents/Home' ./gradlew clean test jar`: BUILD SUCCESSFUL (7 seconds); 190 tests in 18 suites, zero failures/errors/skips.
- `git diff --check`: passed.
- Output: `build/libs/PhoenixBoxHighlighter-2.1.0.jar`. Version and pinned dependencies unchanged; compilation targets Java 17 using the installed JDK 25.
- Domain/settings tests cover exact/wildcard boundaries, IDN, validation, and disabled project-backed defaults.
- Fingerprint tests cover query/form/JSON structure, typed paths, arrays, ignored credentials/container identity, and conservative opaque bodies.
- Collector tests cover retained history, existing Organizer seeding, response grace, live/history overlap, scope changes, cancellation, bounded admission, uncertain writes, and recovery.
- Handler, startup, Swing, and unload tests cover Proxy-only observation, unchanged forwarding, independent pairing failure, and nonblocking shutdown during held API calls.
- `hundredThousandHistoryRowsAreBatchedAndDeduplicated`: 100,000 duplicate rows, 100-row batches, one scheduled continuation, one copy and 99,999 duplicates; 0.515 seconds including fixture/assertion overhead (about 194,000 rows/second in this synthetic run). This is not a distinct-key or real Burp throughput benchmark. Separate admission tests exercise 2,049 pending requests against the 2,048 limit.

The Gradle build reports deprecated features affecting future Gradle 10 compatibility; the current pinned build succeeds.

## Runtime acceptance still pending

No controlled real-Burp acceptance was performed. An existing Burp process was detected and left untouched. Automated mocks cannot establish runtime callback ordering, actual Organizer copy fidelity, UI appearance in Burp, or large distinct-key import performance.

Before release, use an isolated test project and local target to exercise the scenario in plan Task 7: history before enable, concurrent traffic, parameter variations, two containers, paired/request-only copies, existing Organizer items, stop/re-enable, scope switches, reload, wildcard boundaries, and pairing unavailable. Also measure a large real history and queue pressure under Burp API latency. There is no claimed API latency guarantee.

## Review and scope

Fresh whole-branch review is pending. No Firefox, dependency, version, release, or network endpoint changes were made. No push, PR, or merge is part of this implementation.

Implementation decision: retain the user-requested feature branch in this checkout rather than create another worktree. Cost: changes share this checkout.
