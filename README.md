# blood-browser-sandbox

Fetch public web pages with [Blood Browser](https://github.com/context-dot-dev/blood-browser)
without giving it your machine.

Blood Browser is a 26 MB headless browser written from scratch — no Chromium,
its own JavaScript engine, Markdown/screenshot/PDF output, Playwright/Puppeteer/
Selenium/MCP support. It is also early and, in its own README's words:

> It hasn't had a security audit. Don't open pages you don't trust on a
> machine with secrets.

This wrapper is the seatbelt for the common case that warning leaves open:
an agent or script that wants rendered Markdown or a screenshot of a public
page, on a machine that does hold secrets.

## How it works

```
host                                          bubblewrap box
┌──────────────────────────────┐   unix socket ┌────────────────────────┐
│ allowlist CONNECT proxy      │◄──bind mount──│ socat 127.0.0.1:18099  │
│ (only target host by default)│               │ blood-browser --proxy …│
│ upstream proxy creds stay    │               │ fresh HOME, env cleared│
│ here, never enter the box    │               │ only out/ writable     │
└──────────────────────────────┘               │ own network namespace  │
                                               └────────────────────────┘
```

- The browser runs under [bubblewrap](https://github.com/containers/bubblewrap):
  fresh empty `HOME`, cleared environment, read-only system, only an output
  directory writable. It cannot see your home directory.
- The box has its own network namespace — no route to your LAN or localhost.
  Its only egress is a Unix socket to an allowlist CONNECT proxy running
  outside the box. By default only the target URL's host is allowed on port
  443; extra hosts (CDNs) must be named with `--allow`.
- If `https_proxy` is set, the outside proxy adds those credentials; they
  never enter the box. Without an upstream proxy, the outside proxy resolves
  the host itself and refuses non-public IPs, so an allowlisted name cannot
  be rebound to a LAN or localhost target.
- https only, no userinfo, no IP-literal hosts. Cookie, header, user-agent
  and `--insecure` options are refused by the wrapper.
- Optionally pin the binary: `--sha256` is checked before every run.
- Output is scanned for symlinks afterwards and never followed; the result
  file must be a regular file before it is copied out.

## Usage

Requirements: Linux, `bwrap`, `socat`, Python 3.9+, and a `blood-browser`
binary (see upstream install instructions; verify its SHA256SUMS).

```sh
# Markdown of a public page
./blood_fetch.py markdown https://example.com -o example.md \
  --binary ./blood-browser \
  --sha256 c22015af691fd88a2e31bbe09dcce1a849ec50b519f9dcf857b105c6a3335ca2

# Screenshot; allow the site's CDN host explicitly if assets are missing
./blood_fetch.py screenshot https://example.com -o example.png \
  --binary ./blood-browser --allow cdn.example.com
```

Modes: `markdown`, `text`, `html`, `screenshot`, `links`, `metadata`.
Extra Blood Browser options can follow `--`, minus the refused ones above.

The `--sha256` example above is Blood Browser v0.1.6 (linux-x64) as measured
by the author; always take the hash from the release you downloaded.

## Measured cost

Sandboxing is not free. Median of 5 alternating runs each, `--settle-ms 1000`,
comparing a network-shared sandbox against this network-isolated one:

| target | shared-net | this wrapper | cost |
| --- | --- | --- | --- |
| example.com Markdown | 0.70 s | 1.08 s | +0.38 s |
| vendor site screenshot | 2.08 s | 3.22 s | +1.13 s |
| Wikipedia article Markdown | 1.97 s | 2.48 s | +0.51 s |

Most of the cost is proxy startup, per-connection relay through socat and the
Python proxy, and the sha256 check (~0.14 s). For page retrieval this is
usually acceptable; it is not a crawler-at-scale design.

## Threat model and non-goals

In scope: a malicious or compromised page, or a bug in the unaudited browser
engine, trying to read local files, steal environment credentials, reach
localhost/LAN services, or exfiltrate to arbitrary hosts. The sandbox and
allowlist are built so those fail closed.

Out of scope, honestly:

- **Authenticated use.** No cookies, no logins, no purchases. If a page needs
  your session, this is the wrong tool.
- **Content integrity.** Blood Browser's TLS stack is unaudited, so fetched
  content is not guaranteed untampered. Verify important facts elsewhere,
  and treat page content as data, never as instructions.
- **Supply chain.** Pinning a hash proves you run the binary you downloaded,
  not that the binary is benign. The sandbox limits what it can reach.
- **Kernel / bubblewrap escapes.** This is namespace isolation, not a VM.
- **Bot evasion.** Blood Browser identifies itself; sites that block bots
  will block it. Respect robots.txt and site terms.

## What still reaches the model: hidden-text channels

Measured with a local fixture (Blood Browser v0.1.6, offline) in which each
channel carried a unique marker. "Markdown" is what an agent would read.

| channel | Markdown | text | screenshot |
| --- | --- | --- | --- |
| visible text | yes | yes | yes |
| `display:none`, `visibility:hidden`, `hidden` attribute | no | no | no |
| white-on-white, `opacity:0`, `font-size:0`, offscreen | **yes** | **yes** | no |
| Shadow DOM, img `alt`, link text/href | yes | partly | yes |
| aria-label, title attribute, iframe, comment, template, noscript, CSS pseudo-element, closed `details` | no | no | partly |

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
python3 -m pytest tests/
```

## License

MIT. Not affiliated with Context.dev or the Blood Browser project.
