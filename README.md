# PhoenixBox – Firefox Container Proxy Integration

Pair Burp Suite with [PhoenixBox for Firefox](https://github.com/avihayf/PhoenixBox) to route selected Firefox containers through dedicated Burp proxy listeners. Use **Promote** in Firefox to send one session through Burp or compare several accounts side by side.

After you approve pairing in Burp, the extension automatically creates and removes listeners as containers open and close. It identifies each request by its incoming listener (`listenerInterface()`) and labels HTTP and WebSocket history with the container's name and colour. Attribution leaves requests intact. Without an active pairing, new traffic is unlabelled. **Send to Repeater (PhoenixBox)** carries the container name into the tab title.

## Upgrading to 3.0

Install **PhoenixBox 4.0.0 or later in Firefox** before switching Burp to **3.0.0 or later**. Older Firefox clients can add container headers when disconnected. Version 3.0 passes those headers through unchanged.

Open **Highlighter → Connect** in PhoenixBox and approve the new pairing in Burp. Both extensions require protocol 2. Previous credentials and manual codes cannot be reused. If you pair manually, copy a fresh `phx2:` code from Burp. Reconnect open WebSockets to label their new handshakes.

## How It Works

```
   Firefox + PhoenixBox
        │  1. open containers ────────────────▶  control server (127.0.0.1:8079, token)
        │                                         opens a listener per container,
        │  ◀── Work → 127.0.0.1:18081 ────────── e.g. Work → 127.0.0.1:18081
        │
        │  2. Work's traffic → 127.0.0.1:18081
        ▼
   Burp Proxy ─ arrived on Work's listener:
        │         highlight red, note "Work"
        ▼
   Target Server   (receives the request unchanged)
```

- PhoenixBox sends the **full list** of open containers whenever it changes and every 10 seconds.
  A container's listener opens with its first tab and closes 15 seconds after its last one.
  The extension reconciles its listeners to that list, so nothing drifts after a missed message or
  a restart on either side.
- Closing Firefox's last window closes the container listeners 15 seconds later, leaving only your own. If
  Firefox quits or crashes without saying so, they close after **30 seconds** without an update. They
  come back when Firefox does.
- Listeners are Burp **project** settings. The extension only adds and removes listeners it created,
  remembers them with the project, removes leftovers after a crash, and removes all of them when it
  is unloaded. Changing listeners makes Burp restart all of them, yours included, so it only does
  so when the set actually changes.

## Pairing

Pairing is automatic, with one click in Burp:
1. PhoenixBox looks for this extension on the proxy preset's loopback address, or on `127.0.0.1` for a LAN preset (`POST /v1/hello`), and asks to pair (`POST /v1/pair`).
2. The request appears at the top of Burp's **PhoenixBox** tab, with **Allow / Deny**, the requesting extension's `moz-extension://` origin and its client ID.
3. Click **Allow** to give that PhoenixBox its own token. Each decision applies only to the displayed request, which expires after two minutes.

Burp remembers one automatically approved Firefox profile at a time. Approving another profile invalidates the previous profile's token. If discovery fails, copy the manual pairing string, `phx2:<host>:<port>:<token>`, from Burp into PhoenixBox. Treat it like a password.

To revoke access, click **Unpair** in Burp's **PhoenixBox** tab. If there's no automatically approved profile, the button reads **Reset pairing code**. Either action replaces the manual code, revokes automatic access, cancels pending prompts and releases managed listeners.

The Allow click authorizes automatic pairing. The control server is **loopback-only**, on port 8079, or the next port up to 8099 if 8079 is taken. It keeps the first proxy listener's address only when that address is loopback (including IPv6 `::1`); otherwise it uses `127.0.0.1`. A LAN or all-interfaces proxy listener never exposes the control server to the LAN.

Firefox and Burp must run on the **same machine** for direct pairing. Firefox accepts only loopback control addresses on ports 8079–8099, including for saved or manual pairings, and refuses redirects. The proxy listeners carrying test traffic can still use their configured addresses.

Control connections are limited to two workers and 32 queued connections before authentication. Excess connections are closed immediately. Unloading closes active and queued sockets and drops queued work, while an already admitted Burp settings import finishes without interruption.

### Control server safeguards

- Every request must have a single `Host` matching the bound loopback IP or `localhost` and the actual control port. The server compares these values directly without DNS lookup. A rebound domain retains its original hostname, so the server rejects it before dispatching a route.
- The server rejects CORS preflights and any supplied `Origin` outside the `moz-extension://` scheme. Discovery and automatic pairing require that extension origin. Burp prompts you before issuing a new pairing token.
- `/v1/sync` and `/v1/status` require a valid bearer token even when `Origin` is absent. Only an authenticated JSON sync can change listener settings through the control server.

## Listener Addresses

Automatic listeners use the IP of PhoenixBox's **Burp Suite** preset and the first usable port from
**18080** upward (clear of ports that dev servers commonly use, such as 8081–8090). An address is never used if it:

- is the preset's own address,
- overlaps one of your listeners (an *all interfaces* listener covers its port on every IP),
- is the control server's address,
- is already in use by another program. A connect test catches anything listening, including a dev
  server on `0.0.0.0`, so its port is never quietly taken over; a bind test then confirms the IP
  belongs to this machine. A port whose listener has only just closed counts as free.

A container keeps its address, and gets it back the next time it opens. In PhoenixBox a container
can be **pinned** to an exact `ip:port`. If you already built a listener there (say, with invisible
proxying), the extension uses it as-is and never modifies or removes it.

## Supported Colors

| PhoenixBox container colour | Burp Highlight |
|-----------------------------|----------------|
| blue                        | Blue           |
| turquoise                   | Cyan           |
| green                       | Green          |
| yellow                      | Yellow         |
| orange                      | Orange         |
| red                         | Red            |
| pink                        | Pink           |
| purple                      | Magenta        |

Firefox's *toolbar* colour has no Burp equivalent: those containers are named but not highlighted.

## Notes Column

Traffic from a highlighted container gets the **container name** as its note, e.g. `Work`; the highlight
carries the colour. A note you already wrote is never overwritten.

## WebSocket Highlighting

New connections in **Proxy > WebSockets history** inherit the container's color and name from
their opening HTTP handshake. Both text and binary messages are annotated in both directions,
for `ws://` and `wss://` traffic passing through Burp. Message contents and interception decisions
are unchanged, and existing user notes are preserved.

Each connection keeps its original container label if the container is later renamed or its
listener is reassigned. Toolbar-colour containers receive a name without a highlight.

**Reconnect WebSockets after loading or reloading the JAR.** Already-open connections and existing
history are not backfilled. If a handshake cannot be safely matched, its messages remain unchanged.
Pending handshakes expire after five minutes, so reconnect after a longer pause in Intercept.

To check a rebuilt JAR in Burp, open a controlled WebSocket echo page from two differently colored
containers and reconnect both sockets. Send text and binary messages, then confirm that requests
and echoes have the correct labels in WebSockets history. Check both `ws://` and `wss://`, preserve
a note written in Intercept, and confirm that an unattributed connection remains uncolored.

## Sending to Repeater

Right-click a request and choose **Extensions > PhoenixBox – Firefox Container Proxy Integration > Send to Repeater
(PhoenixBox)**. It names the new tab `<number> <container>` — `1 Attacker`, `2 Admin` — so container
attribution survives into Repeater, where tabs cannot otherwise be colored.

> [!NOTE]
> Burp files every extension's items under that extension's own name, so the route is three levels
> deep. Nothing in the API controls this — `provideMenuItems` returns components and Burp decides
> where they go.

The label is read from the note recorded at the receive stage (the container's name), so the entry
works from **HTTP history** as well as **Proxy > Intercept**.

> [!NOTE]
> Burp's Repeater API exposes a tab *name* and nothing else — tabs cannot be tinted by an extension,
> and the tab number cannot be read back, so the extension keeps its own counter. If you mix this
> entry with Burp's built-in **Send to Repeater**, the two sequences drift apart.

Container names are capped at 64 characters and stripped of control characters before they become a
note or a tab label.

## Requirements

- **PhoenixBox** Firefox extension **4.0.0 or later** — [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/phoenixbox/) · [GitHub](https://github.com/avihayf/PhoenixBox)
- Burp Suite (Community or Pro)
- Java 17+ (for building from source)

## Installation

1. Install the **PhoenixBox** Firefox extension:
   - From the Firefox Add-ons store: [addons.mozilla.org/en-US/firefox/addon/phoenixbox](https://addons.mozilla.org/en-US/firefox/addon/phoenixbox/)
   - Or directly from GitHub: [github.com/avihayf/PhoenixBox](https://github.com/avihayf/PhoenixBox)
2. Download the latest `PhoenixBoxHighlighter-<version>.jar` from the [Releases](https://github.com/avihayf/PhoenixBox-Highlighter/releases) page,  
   or [build from source](#building--testing).
3. In Burp Suite, go to **Extensions > Installed > Add**.
4. Set **Extension type** to **Java** and select the JAR.
5. Check that the Extensions list shows **PhoenixBox – Firefox Container Proxy Integration v3.0.0** and Burp has a
   new **PhoenixBox** tab.
6. In PhoenixBox, select the **Burp Suite** proxy preset and turn on the **Highlighter** tile.
   When Burp asks whether to pair PhoenixBox, click **Allow**.

## Building & Testing

```bash
# Run tests
./gradlew test

# Build JAR (build/libs/PhoenixBoxHighlighter-<version>.jar)
./gradlew clean jar
```

## License

Mozilla Public License 2.0. See [LICENSE](LICENSE).

## Credits

Inspired by [PwnFox](https://github.com/yeswehack/PwnFox).

## Author

0xR3DB0MB

## Release assets

PhoenixBox 4.0.0 downloads `PhoenixBoxHighlighter-3.0.0.jar` from the `v3.0.0` GitHub release. Publish that asset before distributing the Firefox build. See [CHANGELOG.md](CHANGELOG.md) for the release notes.
