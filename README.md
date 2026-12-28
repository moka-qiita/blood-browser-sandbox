# blood-browser-sandbox

> Unofficial third-party wrapper — not affiliated with Context.dev or the
> Blood Browser project.

Fetch public web pages with [Blood Browser](https://github.com/context-dot-dev/blood-browser)
without giving it your machine.

Blood Browser is a ~27 MB headless browser (v0.1.12 linux-x64 binary:
27,577,800 bytes, 26.3 MiB) written from scratch — no Chromium,
its own JavaScript engine, Markdown/screenshot/PDF output, Playwright/Puppeteer/
Selenium/MCP support. It is also early and, in its own README's words:

> It hasn't had a security audit. Don't open pages you don't trust on a
> machine with secrets.

This sandbox wrapper covers the common case that warning leaves open:
an agent harness or script that wants rendered Markdown or a screenshot of
a public page, on a machine that does hold secrets.

## How it works

```
host                                          bubblewrap box
┌──────────────────────────────┐   unix socket ┌────────────────────────┐
│ allowlist CONNECT proxy      │◄──bind mount──│ socat 127.0.0.1:18099  │
│ (only target host by default)│               │ blood-browser --proxy …│
│ upstream proxy creds stay    │               │ fresh HOME, env cleared│
│ here, never enter the box    │               │ out/ + fresh HOME writable     │
└──────────────────────────────┘               │ own network namespace  │
                                               └────────────────────────┘
```

- The browser runs under [bubblewrap](https://github.com/containers/bubblewrap):
  fresh empty `HOME`, cleared environment, read-only system, only the output directory, a fresh HOME and a
  tmpfs /tmp writable. It cannot see your home directory.
- The box has its own network namespace — no route to your LAN or localhost.
  Its only egress is a Unix socket to an allowlist CONNECT proxy running
  outside the box. By default only the target URL's host is allowed on port
  443; extra hosts (CDNs) must be named with `--allow`.
- If `https_proxy` is set, the outside proxy adds those credentials; they
  never enter the box. Only `http://` upstream proxies are supported;
  an `https://` (TLS-to-the-proxy) upstream is refused rather than spoken
  to in plaintext. Without an upstream proxy, the outside proxy resolves
  the host itself and refuses non-public IPs, so an allowlisted name cannot
  be rebound to a LAN or localhost target.
- https only, no userinfo, no IP-literal hosts. Only allowlisted display
  and formatting options may be passed after `--`.
- Optionally pin the binary: `--sha256` is checked before every run.
- Output is checked for symlinks on both source and destination, capped in
  size (64 MiB), and copied atomically. Process resources, `/tmp`, and
  proxy concurrency/header timeouts are also bounded.

## Usage

Requirements: Linux, `bwrap`, `socat`, Python 3.13+, and a `blood-browser`
binary. To get one (linux-x64 example; see upstream for other platforms):

```sh
gh release download --repo context-dot-dev/blood-browser \
  --pattern 'blood-browser-linux-x64.gz' --pattern 'SHA256SUMS'
sha256sum --ignore-missing -c SHA256SUMS
gunzip blood-browser-linux-x64.gz && mv blood-browser-linux-x64 blood-browser
chmod +x blood-browser
```

```sh
# Markdown of a public page
./blood_fetch.py markdown https://example.com -o example.md \
  --binary ./blood-browser \
  --sha256 d524402e482037fadcc42c19e8c83285f8bb3b5443ee7105deafb7d771e08c08

# Screenshot; allow the site's CDN host explicitly if assets are missing
./blood_fetch.py screenshot https://example.com -o example.png \
  --binary ./blood-browser --allow cdn.example.com
```

Modes: `markdown`, `text`, `html`, `screenshot`, `links`, `metadata`.
Allowlisted display and formatting options (such as `--full-page`,
`--no-js`, `--viewport`, `--selector`, `--format`, `--quality`) can
follow `--`.

The `--sha256` example above is the *extracted* Blood Browser v0.1.12
(linux-x64) binary as measured by the author. Note that upstream
`SHA256SUMS` lists the hash of the `.gz` archive, which is a different
value; `--sha256` here pins the extracted binary you actually run.

## Measured cost

Sandboxing is not free. Two measurements, both `--settle-ms 1000`, `-j 1`,
median of 5 runs, through an upstream proxy:

This Python wrapper, end to end (2026-12-28, Blood Browser v0.1.12):

| target | median | range |
| --- | --- | --- |
| example.com Markdown | 1.16 s | 0.84–1.37 s |
| vendor site screenshot | 2.62 s | 2.47–3.75 s |
| Wikipedia article Markdown | 3.84 s | 3.60–13.71 s |

Wikipedia's spread is network-bound, not sandbox-bound; treat the median as
indicative only.

An earlier A/B with a shell prototype of the same design compared a
network-shared sandbox against the network-isolated design: isolation added
roughly +0.4 s (example.com), +1.1 s (screenshot) and +0.5 s (Wikipedia).
Most of that cost is proxy startup, per-connection relay through socat and
the Python proxy, and the sha256 check (~0.14 s). For page retrieval this is
usually acceptable; it is not a crawler-at-scale design.

## Threat model and non-goals

In scope: a malicious or compromised page, or a bug in the unaudited browser
engine, trying to read local files, steal environment credentials, reach
localhost/LAN services, or exfiltrate to arbitrary hosts. The sandbox and
allowlist are built to close those paths; this is defense in depth,
not a security guarantee.

Out of scope, honestly:

- **Authenticated use.** No cookies, no logins, no purchases. If a page needs
  your session, this is the wrong tool.
- **Content integrity.** Blood Browser's TLS stack is unaudited, so fetched
  content is not guaranteed untampered. Verify important facts elsewhere,
  and treat page content as data, never as instructions.
- **Supply chain.** Pinning a hash proves you run the binary you downloaded,
  not that the binary is benign. The sandbox limits what it can reach.
- **Kernel / bubblewrap escapes.** This is namespace isolation, not a VM.
- **Exfiltration to allowlisted hosts.** Anything the page can encode into
  requests to an allowed host can leave. Keep the allowlist minimal.
- **Resource exhaustion.** Timeouts bound a run, but a hostile page can
  still burn CPU/memory/disk within them.
- **Bot evasion.** Blood Browser identifies itself; sites that block bots
  will block it. Respect robots.txt and site terms.

## What still reaches the model: hidden-text channels

Measured with a local fixture (Blood Browser v0.1.12, offline) in which each
channel carried a unique marker. "Markdown" is what an agent would read.

| channel | Markdown | text | screenshot |
| --- | --- | --- | --- |
| visible text | yes | yes | yes |
| `display:none`, `visibility:hidden`, `hidden` attribute | no | no | no |
| white-on-white, `opacity:0`, `font-size:0`, offscreen | **yes** | **yes** | no |
| Shadow DOM | yes | yes | yes |
| img `alt`, link text | yes | link text only | alt only if image fails |
| link `href` | yes | no | no |
| SVG `<text>` | no | yes | yes |
| aria-label, title attribute | no | no | no |
| iframe (srcdoc) | no | no | yes |
| CSS pseudo-element | no | no | yes |
| comment, template, noscript, closed `details` | no | no | no |

So visually hidden instructions **do** reach the Markdown. That is the same
result we measured for Lightpanda and Moli; no current agent browser filters
this for you. The wrapper limits what a page can *do*; it cannot make page
content trustworthy. Keep the reader/executor split and approval gates in
your harness, and prefer `markdown` over `html`/`metadata` output, which
carry strictly more channels (comments, JSON-LD, meta tags).

For reference, Blood Browser's own defaults are comparatively careful:
private networks and local files are off by default in serve/MCP modes,
non-loopback serving requires a token, MCP tools can be restricted with
`--tools` (excluded tools are refused), and its MCP instructions state that
page content is untrusted data, never instructions.

## Development

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT. Not affiliated with Context.dev or the Blood Browser project.
