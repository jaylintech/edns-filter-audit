# EDNS0 Deep-Dive, Roaming Attribution & Portable Network Filter Audit

This repository contains three complementary tools:

1. **`dns-filter-audit-quiet.ps1`** ([`./dns-filter-audit-quiet.ps1`](./dns-filter-audit-quiet.ps1)) — An **EDR-quiet, single-file PowerShell audit** built specifically for running on client Windows PCs monitored by Huntress, Microsoft Defender, SentinelOne, or CrowdStrike (no unsigned `.exe`, no child processes, no process scanning, and no malware/phishing test domains by default).
2. **`dns-filter-audit.exe`** ([`./dns_audit/`](./dns_audit/)) — A **standalone, zero-dependency single-binary diagnostic tool** (compiled from pure Go) with full local roaming-agent detection and category test domains for lab or internal testing.
3. **`edns_poc`** ([`./edns_poc/`](./edns_poc/)) — A pure-stdlib Python 3 protocol lab demonstrating EDNS0 wire encoding, HMAC-signed roaming identity TLVs (`65001`), Cisco Umbrella `0x6942` (`26946`) TLV modeling, RFC 8914 Extended DNS Errors, middlebox stripping simulation, and DoH bypass.

---

## Part 0: EDR-Quiet Client PC Tool (`dns-filter-audit-quiet.ps1`)

Use [`dns-filter-audit-quiet.ps1`](./dns-filter-audit-quiet.ps1) on managed client endpoints where dropping an unsigned Go `.exe`, spawning external utilities, or resolving `internetbadguys.com` could create EDR or SOC noise.

### Comparison: `dns-filter-audit-quiet.ps1` vs. `dns-filter-audit.exe`

| Aspect | `dns-filter-audit-quiet.ps1` (Client PCs) | `dns-filter-audit.exe` (Lab / Internal) |
|---|---|---|
| Format | Human-readable `.ps1` (built-in Windows PowerShell 5.1+ & .NET) | Compiled Go `.exe` |
| Child processes | None (pure `.NET` sockets + `Get-DnsClientServerAddress`) | Spawns `ipconfig /all` and `tasklist` |
| Local agent scanning | None | Scans running processes for security agents |
| Threat-category domains | Off by default (opt-in via `-IncludeCategoryTests`) | Queries `internetbadguys.com` & `malware.testcategory.com` |
| Disk writes | None unless `-OutFile` is given | None unless `--out` is given |

### Usage

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\dns-filter-audit-quiet.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\dns-filter-audit-quiet.ps1 -Json -OutFile report.json
powershell -NoProfile -ExecutionPolicy Bypass -File .\dns-filter-audit-quiet.ps1 -IncludeCategoryTests
powershell -NoProfile -ExecutionPolicy Bypass -File .\dns-filter-audit-quiet.ps1 -PortHost vpn.example.com -Ports 691,8443
```

---

## Part 1: Portable Go Diagnostic Tool (`dns_audit/`)

Compile and drop `dns-filter-audit.exe` onto a Windows PC to run it—no Python, no Go, no admin privileges, and no installer required at runtime.

### Quick Usage

- **Double-click `dns-filter-audit.exe`** in Windows Explorer (automatically pauses at the end so you can read the report).
- **Command line:**
  ```powershell
  .\dns-filter-audit.exe --no-pause
  .\dns-filter-audit.exe --json --out audit-report.json --no-pause
  .\dns-filter-audit.exe --timeout 5 --no-pause
  .\dns-filter-audit.exe --port-host vpn.example.com --ports 691,8080 --no-pause
  .\dns-filter-audit.exe --skip-ports --no-pause
  ```

### What `dns_audit` Checks (in ~2–6 seconds)

1. **Local Host & Roaming Agents**: Reads configured DNS servers, probes loopback `127.0.0.1:53`, and checks running processes for Cisco Umbrella/Secure Client, DNSFilter, Cloudflare WARP, NextDNS, Zscaler, FortiClient, Tailscale, AdGuard, ScoutDNS, or DefensX.
2. **Resolver Egress & Public IP Attribution**: Queries `whoami.ds.akahelp.net`, `o-o.myaddr.l.google.com`, `myip.opendns.com`, and `debug.opendns.com` across System DNS, UDP/53 (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `208.67.222.222`), and DoH, then performs reverse PTR + IPv4/IPv6 CIDR matching to identify upstream proxy/DNS providers.
3. **LAN vs. ISP/Cloud Proxy Localization & Ad-Blocker Fingerprinting**: Measures cached UDP/53 `8.8.8.8` vs. `1.1.1.1` latency and TTL sharing (vs. WAN DoH/DoT RTT), probes `CHAOS TXT version.bind`, checks multi-upstream forwarding, and inspects sinkhole TTLs on benign ad domains (`doubleclick.net`, `pagead2.googlesyndication.com`) to distinguish **local LAN ad-blockers** (e.g. AdGuard Home `0.0.0.0` TTL=10, Pi-hole `0.0.0.0` TTL=2) from **ISP/cloud filters**.
4. **EDNS0 Survival & Transparent Interception**: Compares UDP/53 vs. DoH `NSID` (Option 3), `COOKIE` (Option 10), `Geo-ECS` (Option 8 US vs. EU steering on `8.8.8.8`), and live `EDE` (Option 15 on `dnssec-failed.org`).
5. **Content Filtering, SafeSearch & Canaries**: Tests benign canary domains across System DNS, UDP/53 `8.8.8.8`, and DoH to distinguish **System-DNS filtering** from **transparent inline network filtering**:
   - `use-application-dns.net` (Mozilla DoH opt-out canary)
   - `mask.icloud.com` (Apple iCloud Private Relay block canary)
   - `doubleclick.net` & `pagead2.googlesyndication.com` (benign ad-blocker sinkhole & TTL checks)
   - `www.google.com`, `www.bing.com`, `www.youtube.com` (forced SafeSearch / Restricted Mode VIPs & CNAMEs)
   - `internetbadguys.com` & `malware.testcategory.com` (benign phishing/malware test domains; opt-in on `dns-filter-audit-quiet.ps1`)
   - `dnssec-failed.org` (DNSSEC validation check)
6. **Encrypted DNS & TCP/53 Reachability**: Checks whether DoH (443), DoT (853), and TCP/53 are reachable or blocked.
7. **Outbound Port & PC-vs-Router Firewall Audit**: Probes Barracuda VPN (`TCP/691`) plus standard business/VPN/mail/UDP ports (`80`, `443`, `587`, `853`, `993`, `1194`, `1723`, `3389`, `4500`, `8443`, `UDP/123` NTP, `UDP/3478` STUN, plus custom `--ports`/`-Ports` against `portquiz.net` or `--port-host`/`-PortHost`), and inspects local Windows Firewall outbound `Block` rules + socket errors (`WSAEACCES 10013`) to distinguish **blocked by the PC (`PC_FIREWALL`)** vs. **blocked by the router/ISP (`ROUTER_OR_ISP`)**.

### Building / Cross-Compiling from `dns_audit/`

```powershell
cd dns_audit
go test -v ./...
go build -o "..\dns-filter-audit.exe" .
```

> **Note:** Omitting `-ldflags="-s -w"` preserves Go symbol metadata (and optionally Authenticode-signing the binary further reduces Windows Defender heuristic false positives).

To build for macOS or Linux:
```powershell
$env:GOOS="linux"; $env:GOARCH="amd64"; go build -o "..\dns-filter-audit-linux" .
$env:GOOS="darwin"; $env:GOARCH="arm64"; go build -o "..\dns-filter-audit-macos" .
```

---

## Part 2: Python EDNS0 Roaming Identity & Middlebox Lab (`edns_poc/`)

```text
+-------------------------------------------------------------------+
| DNS Header (12 bytes): TXID | Flags | QD=1 | AN | NS | AR (+1 OPT)|
+-------------------------------------------------------------------+
| Additional Section -> OPT Pseudo-RR (TYPE=41):                    |
|   RDATA: Repeated [OptionCode:16b][OptLen:16b][Data...]           |
|   e.g. 3=NSID, 8=ECS, 10=COOKIE, 15=EDE, 26946=0x6942, 65001=ID   |
+-------------------------------------------------------------------+
```

Run the local 5-scenario attribution & SecurityEdge lab, standalone server, or Python live probe:

```powershell
python -m unittest discover -s edns_poc -v
python -m edns_poc.client demo
python -m edns_poc.client probe-live
python -m edns_poc.client roam --server 127.0.0.1:5353 --user bob --ecs 203.0.113.55/24 --include-umbrella --hexdump
```

---

## Repository Structure

```text
.
├── dns-filter-audit-quiet.ps1   # EDR-quiet PowerShell client network audit
├── dns_audit/                   # Pure-Go portable network filter audit source & tests
├── edns_poc/                    # Pure-Python EDNS0 wire codec, server, middlebox & CLI
├── .github/workflows/ci.yml     # GitHub Actions CI (Python & Go tests + build)
├── LICENSE                      # MIT License
└── README.md
```

## License

MIT — see [LICENSE](./LICENSE).
