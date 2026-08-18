# lawsp — Local API & Webhook Security Proxy

A lightweight Python CLI that sits between your local app/webhook sender
and a real API endpoint, inspecting every request/response pair in real
time for leaked secrets, missing OWASP security headers, weak JWTs, and
verbose error/stack-trace leaks — with either a colorized terminal audit
or a live desktop dashboard.

```
[Local App / Webhook] ---> [lawsp] ---> [Target Endpoint]
                              |
                 - Checks OWASP security headers
                 - Flags leaked secrets (API keys, JWTs) via regex + entropy
                 - Parses JWTs (alg=none, missing sig, expiry)
                 - Detects verbose error/stack-trace leaks
                 - Prints a colorized terminal audit, or shows a live GUI
```

## Requirements & dependencies

- **Python 3.10 or later** (uses PEP 604 `X | None` union-type syntax).
- **No third-party packages, ever, for the core CLI/proxy.** Everything it
  uses ships in the Python standard library: `http.server`, `urllib`,
  `ssl`, `threading`, `queue`, `re`, `json`, `base64`, `time`, `argparse`.
- **Tkinter** — only if you use `--gui`. It's part of the standard library
  and needs no `pip install`, but on Linux it's commonly a separate OS
  package:

  | Platform | Tkinter availability |
  |---|---|
  | Windows / macOS (official python.org installer) | Bundled — nothing to do |
  | Debian / Ubuntu | `sudo apt install python3-tk` |
  | Fedora | `sudo dnf install python3-tkinter` |
  | Arch | `sudo pacman -S tk` |

  If tkinter isn't installed, the plain CLI/terminal mode still works
  perfectly — `lawsp.gui` is only imported when `--gui` is passed.
- **`pip`/`setuptools`** — only needed once, to install the `lawsp`
  command itself (`pyproject.toml` uses a standard setuptools build).

## How to use it

1. **Install** (one time, in a virtual environment):

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate      # Windows: .venv\Scripts\activate
   pip install -e .
   ```

2. **Point it at the real endpoint** your app or webhook sender normally
   talks to:

   ```bash
   lawsp --target https://api.example.com --port 8080
   ```

3. **Redirect your app/webhook sender at the proxy** instead of the real
   host — e.g. change your app's base URL / webhook callback URL to
   `http://127.0.0.1:8080`. `lawsp` forwards every request to the real
   target, scans both the request and the real response, relays the
   response back unmodified, and reports what it found.

4. **Read the audit.** By default it prints straight to the terminal:

   ```
   ──────────────────────────────────────────────────────────────────
   16:06:18  GET /leak -> 200   (target: http://127.0.0.1:5000)
   ──────────────────────────────────────────────────────────────────
     [CRITICAL] secret-leak: Possible AWS Access Key ID exposed
                location: response body
                detail:   AKIAFA...KEFAKE
     [WARNING]  missing-header: Missing Content-Security-Policy response header
     [INFO]     info-leak: Server header discloses version info
     Summary: 1 CRITICAL, 1 WARNING, 4 INFO
   ──────────────────────────────────────────────────────────────────
   ```

   Or add `--gui` for a live-updating desktop window instead (see below).

5. **(Optional) Export structured results** with `-o findings.jsonl` to
   feed the same findings into another tool, CI gate, or log pipeline.

6. **Stop it** with `Ctrl+C` (terminal mode) or by closing the window
   (GUI mode).

### CLI options

| Flag | Description |
|---|---|
| `-t, --target URL` | Real endpoint to forward to (required) |
| `-p, --port N` | Local listen port (default `8080`) |
| `-o, --json-export PATH` | Append one JSON record per request (JSON Lines) |
| `--insecure` | Skip TLS verification when forwarding to HTTPS targets |
| `--color` / `--no-color` | Force or disable colorized terminal output |
| `--gui` | Show a live desktop dashboard instead of terminal output |
| `--version` | Print the version and exit |

### Desktop GUI

```bash
lawsp --target https://api.example.com --port 8080 --gui
```

Each request appears as a color-coded row (red = has a CRITICAL finding,
yellow = WARNING-only, green = clean) with live running totals in the
header; click a row's disclosure triangle to drill into every individual
finding. `--json-export` still works alongside `--gui` and writes in the
background as usual; the **Clear** button resets the view without
restarting the proxy.

### Try it against the included vulnerable demo server

No real API needed to see it work — a deliberately insecure local server
ships with the repo:

```bash
python3 examples/vulnerable_server.py &          # insecure target on :5000
lawsp --target http://127.0.0.1:5000 --port 8080 &
curl http://127.0.0.1:8080/leak       # leaks a fake AWS key + Stripe key
curl http://127.0.0.1:8080/jwt-none   # returns a JWT signed with alg=none
curl http://127.0.0.1:8080/error      # returns a raw Python traceback
```

All "secrets" in the demo server are fake placeholders that only exist to
exercise the detection regexes.

## What it checks

- **Secret leak detection** (`lawsp/checks/secrets.py`) — regex patterns for
  AWS keys, Stripe keys, GitHub/Slack tokens, PEM private key blocks, and
  generic `api_key=`/`secret=` assignments, plus a Shannon-entropy pass that
  flags long random-looking tokens no named pattern caught.
- **OWASP security headers** (`lawsp/checks/headers.py`) — flags missing
  `Content-Security-Policy`, `Strict-Transport-Security` (HTTPS targets
  only), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`; verbose `Server`/`X-Powered-By` version disclosure;
  `Set-Cookie` missing `Secure`/`HttpOnly`/`SameSite`.
- **JWT inspector** (`lawsp/checks/jwt_inspector.py`) — finds JWTs in
  headers/bodies and flags `alg: none`, empty/missing signature segments,
  and expired `exp` claims.
- **Verbose error leaks** (`lawsp/checks/errors.py`) — detects raw Python
  tracebacks, Flask/Django debug pages, Java/.NET/Node stack traces, SQL
  errors, and PHP fatal errors in response bodies.

## Use cases

- **Catching hardcoded secrets before they escape dev.** Run your local
  app's API traffic through `lawsp` while developing — it flags an
  accidentally committed AWS/Stripe/GitHub key or private key block the
  moment it appears in a request or response, instead of finding out
  after a git push.
- **Webhook development.** Point Stripe/GitHub/Slack (or any) webhook
  deliveries at `lawsp` in front of your local receiver to see exactly
  what's arriving — verify signing headers are present, no secrets are
  being echoed back in error responses, and payloads aren't leaking
  internal data.
- **JWT auth debugging.** Instantly spot an `alg=none` downgrade, a
  missing signature, or a silently-expired token being accepted while
  iterating on an auth flow — issues that are easy to miss reading raw
  JSON by eye.
- **Pre-deploy security sanity check.** Exercise your API's golden-path
  and error-path requests through the proxy before shipping to staging —
  a quick way to catch missing OWASP headers or a debug/stack-trace page
  that got left enabled.
- **DevSecOps pipeline integration.** `--json-export` writes structured
  JSON Lines per request, so a CI job can replay a test suite through
  `lawsp` and fail the build on any CRITICAL finding.
- **Security/API training and demos.** The included vulnerable demo
  server plus `--gui` make it easy to show, live, what a leaked API key,
  an `alg=none` JWT, or a verbose stack trace actually look like on the
  wire — useful for onboarding or a lunch-and-learn.
- **Manual QA/exploratory testing.** QA engineers poking at an API by
  hand get a security lint "for free" on every request they already send,
  without standing up a full scanner.
- **Authorized pentest/bug-bounty recon.** During an engagement you're
  authorized for, route target-API traffic through the proxy to quickly
  triage low-hanging findings (missing headers, exposed tokens) while you
  focus manual effort elsewhere.
- **Portfolio/learning project.** Demonstrates HTTP/TLS protocol
  fundamentals, JWT/auth mechanics, and building real dev tooling —
  useful as a GitHub project to show hands-on security + systems skills.

## Run tests

```bash
python3 -m unittest discover -s tests
```

## Design notes

- Zero third-party runtime dependencies for the core CLI. The proxy is a
  `ThreadingHTTPServer` (`http.server`) forwarding via `urllib.request`.
- Explicit reverse-proxy mode: point your app at `lawsp` instead of the real
  host. No client-side CA trust setup needed (unlike a MITM forward proxy).
- Findings are structured (`lawsp/finding.py`, `Severity` enum) so the same
  scan results feed the colorized terminal report, the desktop GUI, and the
  `--json-export` JSON Lines output from one code path.
- The GUI (`lawsp/gui.py`) is Tkinter-only and lazily imported, so the rest
  of the tool has no dependency on it being installed.
