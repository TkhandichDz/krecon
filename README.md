# krecon — Bug Bounty Recon Toolkit

```
    ██╗  ██╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
    ██║ ██╔╝██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
    █████╔╝ ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
    ██╔═██╗ ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
    ██║  ██╗██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
                    v1.1.0 — @kadi
```

A modular, ban-safe recon tool built for bug bounty hunters. Passive-first, rate-limited, with built-in Tor proxy rotation, JavaScript analysis, technology fingerprinting, vulnerability classification, and HTML report generation — all in one command.

[📖 النسخة العربيّة / Arabic Version](README.ar.md)

## Features

- **Passive-first** — Archives and DNS before touching the target
- **Ban-safe** — Rate limiting, random delays, and Tor IP rotation
- **JS Analysis** — Extracts API endpoints, secrets, internal URLs from JavaScript bundles
- **Technology Detection** — WordPress, GraphQL, Swagger, `.git`, `.env` with false-positive filtering
- **Vulnerability Classification** — IDOR, SSRF, SQLi, XSS, SSTI, LFI, Open Redirect
- **Proxy Support** — Tor (auto-rotating IP), Burp Suite, or any HTTP proxy
- **HTML Reports** — Dark-themed, self-contained, offline-ready
- **Modular** — Run all modules or pick specific ones
- **Fallbacks** — Works without external tools (Python-only fallbacks for every module)

## Quick Start

```bash
# Full recon
python3 krecon.py target.com

# Through Tor (auto-rotating IP — no bans)
python3 krecon.py target.com --tor

# Passive only (zero requests to target)
python3 krecon.py target.com --passive-only

# With explicit scope file
python3 krecon.py target.com -s scope.txt

# Through Burp proxy
python3 krecon.py target.com -x http://127.0.0.1:8080

# Specific modules only
python3 krecon.py target.com -m subs,live,js

# Check your current IP
python3 krecon.py target.com --check-ip --tor
```

## Installation

```bash
git clone https://github.com/TkhandichDz/krecon.git
cd krecon

# Optional but recommended
pip3 install --user PySocks   # Tor SOCKS5 support
pip3 install --user pyyaml    # config.yaml parsing
```

### External Tools (optional — Python fallbacks exist)

| Tool | Purpose | Install |
|------|---------|---------|
| `subfinder` | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx` | Live host probing + tech detect | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `gau` | Archive URL collection | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| `waybackurls` | Wayback Machine URLs | `go install github.com/tomnomnom/waybackurls@latest` |
| `katana` | Active web crawling | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `gf` | URL pattern classification | `go install github.com/tomnomnom/gf@latest` |

krecon works without any of these — each module has a Python fallback. External tools are faster and more thorough.

## Modules

### 1. `subs` — Subdomain Enumeration
Discovers subdomains via `subfinder` or `crt.sh` API fallback. Always adds the root domain. Deduplicates and sorts.

### 2. `live` — Live Host Discovery
Probes subdomains with `httpx` (or `urllib` fallback). Detects technologies, status codes, titles. Warns on 403/429 (rate limiting).

### 3. `urls` — URL Discovery
**Phase 1 (Passive):** `gau` + `waybackurls` — no requests to target.
**Phase 2 (Active):** `katana` crawl — rate-limited. Extracts parameterized URLs separately.

### 4. `js` — JavaScript Analysis
Fetches JS files, discovers chunks, and runs regex extraction for:
- API endpoints (`/api/`, `/v1/`, `/oauth`, `/graphql`)
- Secrets (API keys, tokens, passwords, AWS keys, Sentry DSN)
- Internal/dev URLs (staging, localhost, internal)
- IDOR patterns (user_id, order_id, account_id)
- Role/permission checks, debug references, GraphQL, WebSocket

### 5. `classify` — Vulnerability Classification
Pipes URLs through `gf` patterns (or built-in regex fallback):

| Pattern | Parameters matched |
|---------|-------------------|
| `idor` | id=, user_id=, order_id=, ref=, uuid= |
| `ssrf` | url=, redirect=, dest=, proxy=, fetch= |
| `sqli` | id=, query=, search=, order=, sort= |
| `xss` | q=, search=, msg=, error=, name= |
| `ssti` | template=, name=, page= |
| `redirect` | url=, next=, return=, goto= |
| `lfi` | file=, page=, path=, include= |

### 6. `tech` — Technology Detection & Probing
Auto-detects and probes:
- **WordPress** — user enum, page listing, namespace discovery
- **GraphQL** — introspection, field suggestion fallback
- **API Docs** — Swagger, OpenAPI, Redoc
- **Info Disclosure** — `.git/HEAD`, `.env`, `/server-status`, `/debug`, `/actuator/health`

**False-positive filtering:** Verifies response content, not just status codes. HTML catch-all pages are automatically skipped.

### 7. `proxy` — Proxy & Tor Rotation
- **Tor** — SOCKS5 via PySocks, auto-rotates circuit every N requests
- **HTTP Proxy** — Burp Suite or paid rotating proxies
- Passes proxy flags to CLI tools (httpx, katana, nuclei, ffuf, gobuster)

### 8. `report` — HTML Report
Self-contained dark-themed HTML report with:
- Summary cards (color-coded severity)
- High-priority findings (secrets, internal URLs)
- Subdomain table with status badges
- Technology detection results
- Vulnerability classification breakdown
- Collapsible sections

## Options

| Flag | Short | Description |
|------|-------|-------------|
| `--modules` | `-m` | Comma-separated modules: `subs,live,urls,js,classify,tech,report` |
| `--scope` | `-s` | Scope file (one host per line) |
| `--proxy` | `-x` | HTTP proxy URL |
| `--handle` | `-u` | Researcher handle (User-Agent + X-Bug-Bounty header) |
| `--tor` | `-T` | Route through Tor (auto-rotating IP) |
| `--passive-only` | `-p` | Passive only — no requests to target |
| `--aggressive` | `-a` | High rate (30 req/s, 10 threads) — explicit permission only |
| `--check-ip` | | Show current IP and exit |
| `--config` | `-c` | Custom YAML config file |

## Configuration

```yaml
# config.yaml
handle: "kadi"
rate_limit: 5
concurrency: 3
delay_ms: 300
timeout: 15

tor:
  enabled: false
  socks: "socks5://127.0.0.1:9050"
  rotate_every: 20
```

## Project Structure

```
krecon/
├── krecon.py              # CLI entry point
├── config.yaml            # Default configuration
├── README.md              # English documentation
├── README.ar.md           # Arabic documentation
└── modules/
    ├── subdomains.py      # Subdomain enumeration
    ├── livehosts.py       # Live host probing
    ├── urls.py            # URL discovery (passive + active)
    ├── jsanalyzer.py      # JavaScript analysis
    ├── classifier.py      # Vulnerability classification
    ├── techdetect.py      # Technology detection
    ├── proxy.py           # Proxy & Tor rotation
    └── reporter.py        # HTML report generation
```

## Example Output

```
krecon complete — example.com (22m)

  subdomains   : 23
  live hosts   : 12
  urls         : 11,211
  js endpoints : 15
  secrets      : 2
  internal     : 7
  gf/idor      : 74
  gf/ssrf      : 534
  gf/xss       : 12,095

  report       : recon/example.com/report.html
```

## Legal Disclaimer

This tool is intended for **authorized security testing only**. Only use it against targets you have explicit permission to test (bug bounty programs, authorized pentests, or your own systems). Unauthorized scanning may be illegal.

## Author

**Kadi Kadanov** — [@Kadanov](https://github.com/Kadanov)
