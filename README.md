# Vauban

[![CI](https://github.com/tekdwn/Vauban/actions/workflows/ci.yml/badge.svg)](https://github.com/tekdwn/Vauban/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Vauban** is a self-hosted **inside-out security posture and Purple Team orchestration platform** written in Go (`1.23+`).

It continuously correlates internal host telemetry collected by **`starfort`** agents against external perimeter exposure verified by **`sapper`** vantage agents—surfacing **Unexpected Firewall Exposures** and **TLS / HTTP Security Header Drift**—while enforcing strict cryptographic and architectural guardrails so that compromising any single node (even the central control plane) cannot escalate into arbitrary remote code execution or unauthorized third-party scanning.

---

## Key Capabilities

- **Inside-Out Port & Exposure Diffing**: Compares native Linux `/proc/net/{tcp,tcp6,udp,udp6}` socket inventories (`0.0.0.0`/`::` vs. `127.0.0.1`/`::1`) and `intended_public` host policies against external TCP reachability probes.
- **Passive TLS & HTTP Header Auditing**: Audits negotiated TLS protocol versions, cipher suites, X.509 chain trust, 14-day certificate expiration windows, baseline HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), and `Server` banner leakage.
- **Dual-Mode Signed Remediations & Closed-Loop Verification**: Run `vauban-server` in default air-gapped **`offline`** mode (zero signing keys on the server; sign locally via `vauban-ctl sign`) or opt into **`active`** pull-only order dispatch (`-mode active -admin-ed25519-key`) to queue Ed25519-signed typed orders from the console/API for `starfort` to pull over mTLS. Each `starfort` host reports its local read-only/allowlist capabilities in inventory and enforces them locally before scheduling a targeted `sapper` re-check.
- **Zero-CDN Air-Gapped Dark-Mode Console**: Embedded directly into `vauban-server` via Go `embed.FS` with strict `Content-Security-Policy` headers and zero external dependencies—ready for isolated management VPNs.

---

## Architecture & Non-Negotiable Security Invariants

```text
   External Untrusted VPS                Private Admin Network               Internal Protected Hosts
  ┌──────────────────────┐              ┌──────────────────────┐             ┌──────────────────────┐
  │       sapper         │  Outbound    │    vauban-server     │   Outbound  │       starfort       │
  │  cert OU=role:sapper ├─────────────►│  TLS 1.3 mTLS (:8443)│◄────────────┤ cert OU=role:starfort│
  │                      │  HTTPS Pull  │  SQLite + Correlator │  HTTPS Pull │  (--read-only=true)  │
  └──────────┬───────────┘              └──────────▲───────────┘             └──────────┬───────────┘
             │                                     │                                    │
             ▼                            Local/VPN│Admin (:9444)                       ▼
   Local Domain/CIDR Lock                ┌─────────┴──────────┐               Offline Admin Ed25519
   + _vauban-verify TXT Proof            │  vauban-ctl & Web  │               Public Key Verification
   + DNS Rebinding Guard                 │  (Holds Offline    │               + Replay Nonce Cache
   + Rate-Limited Passive Checks         │   Ed25519 Key)     │               + Compiled Action Enum
                                         └────────────────────┘
```

Every component enforces four non-negotiable invariants (documented in full in [`ARCHITECTURE.md`](ARCHITECTURE.md)):

1. **Pull-Only Communication**: `starfort` and `sapper` open **zero inbound listening sockets**. All agent communication is outbound HTTPS polling initiated by the agents toward `vauban-server`.
2. **Strict TLS 1.3 mTLS, Two-Tier PKI Renewal, & `OU` Role Separation**: All agent traffic enforces mutually authenticated **TLS 1.3** (`tls.RequireAndVerifyClientCert`) backed by an offline Root CA and a 90-day `MaxPathLen=0` Intermediate Issuing CA (enabling automatic zero-restart leaf certificate renewal and immediate serial revocation). Client certificates encode a single role in Subject `OrganizationalUnit`:
   - `OU=role:sapper` is locked strictly to `/api/v1/sapper/*` and receives `403 Forbidden` on `/api/v1/starfort/*` and `/api/v1/admin/*` (preventing a compromised external VPS from reading internal host inventory). Also enforces write-once leased job reports ordered strictly by server receipt sequence.
   - `OU=role:starfort` is locked strictly to `/api/v1/starfort/*`.
   - `/api/v1/admin/*` and the embedded dashboard run on a separate local/VPN management listener (`127.0.0.1:9444`, with optional TLS 1.3) that rejects all agent client certificates, requires a mandatory Bearer token (`>= 16` chars), and enforces `Host`, `Origin`, and `Content-Type: application/json` checks against CSRF and DNS rebinding.
3. **No Arbitrary Command Execution**:
   - In default **`-mode offline`**, `vauban-server` holds **zero** Ed25519 private signing keys (`-admin-ed25519-key` is rejected at startup and `POST /api/v1/admin/remediations/dispatch` returns `403 Forbidden`). Operators who prefer one-click console/API order dispatch can explicitly opt into **`-mode active -admin-ed25519-key <0600-key-path>`**, where `vauban-server` signs typed orders queued for `starfort` to **pull** over TLS 1.3 mTLS (still 100% pull-only, zero inbound connections to hosts).
   - `starfort` runs unprivileged in `--read-only=true` mode by default (collecting inventory and reporting local remediation capabilities, while rejecting all remediation tasks).
   - Even when `--read-only=false` is explicitly enabled (which requires persistent on-disk `nonce_state_path`), `starfort` executes only verified absolute binary paths (zero shell interpreters; `sh`/`bash` and parent `PATH` lookups are blocked), accepts only a compiled enum of typed actions (`ACTION_RELOAD_SERVICE`, `ACTION_UPDATE_PACKAGE`, `ACTION_APPLY_FIREWALL_RULE`) validated against strict parameter regexes, verifies the canonical JSON **Ed25519** signature + target binding + TTL + single-use replay nonces, and restricts targets to its local read-only `/etc/vauban/starfort.json` allowlist.
4. **Safe & Scoped Perimeter Auditing**:
   - `sapper` enforces a local `allowed_targets` list of owned domains and CIDRs, refusing out-of-scope jobs even if dispatched by a compromised server.
   - For domain targets, `sapper` queries `_vauban-verify.<domain>` DNS `TXT` records and verifies a deterministic per-domain `HMAC-SHA256(secret, domain)` token before opening any probe socket, pins the verified unmapped IP to block DNS rebinding across all IANA special-use ranges (RFC 1918, `169.254.169.254` cloud IMDS, `100.64.0.0/10` CGNAT, NAT64, 6to4), enforces global and per-target concurrency/RPS ceilings, never follows HTTP redirects, and performs strictly non-destructive checks.

---

## Repository Layout

```text
Vauban/
├── cmd/
│   ├── vauban-server/   # Central mTLS control plane, correlator, web UI, and `pki` CLI
│   ├── vauban-ctl/      # Offline/workstation admin CLI for findings & local Ed25519 task signing
│   ├── starfort/        # Internal Linux inventory & allowlisted defensive remediation agent
│   └── sapper/          # External scoped, non-destructive perimeter auditing agent
├── internal/
│   ├── correlator/      # Inside-out correlation engine & post-remediation verification scheduler
│   ├── server/          # Dual-listener TLS 1.3 mTLS agent router & local/VPN admin API
│   ├── store/           # Pure-Go SQLite persistence (`modernc.org/sqlite`)
│   ├── starfort/        # Native `/proc/net/*` collector, config loader, and allowlisted executor
│   └── sapper/          # Scope/DNS-TXT guard, rate-limited TCP/TLS/HTTP auditor, and mTLS worker
├── pkg/
│   ├── crypto/          # ECDSA P-256 internal CA, TLS 1.3 mTLS builders, Ed25519 canonical JSON signing
│   └── protocol/        # Shared wire DTOs, action enums, and shell-metacharacter/regex validators
├── web/                 # Zero-CDN dark-mode operational dashboard embedded via `embed.FS`
├── deploy/              # Hardened systemd units (`systemd/`) and 3-node Docker Compose lab
└── ARCHITECTURE.md      # Threat model and non-negotiable security invariants
```

---

## Quickstart: 3-Node Docker Compose Lab

Spin up the complete 3-node topology (`vauban-server`, `starfort`, and `sapper`) with automatic PKI bootstrapping and an intentionally exposed internal port (`0.0.0.0:9090`) to see inside-out correlation in action:

```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

1. Open **`http://127.0.0.1:9444`** in your browser.
2. Enter the lab Admin Bearer Token in the top bar: `vauban-lab-admin-token-2026`.
3. Inspect the three operational tabs:
   - **1. Topology & Diff Matrix**: Shows `127.0.0.1:5432` (Loopback Bound), `0.0.0.0:8080` (Intended Public), and `0.0.0.0:9090` highlighted in red as **`UNEXPECTED EXPOSURE`**.
   - **2. TLS & Header Posture**: Displays missing HTTP security headers and `Server` banner exposure.
   - **3. Remediation Queue & Audit Trail**: Displays correlated findings, one-click `vauban-ctl` offline signing commands, and post-remediation `sapper` re-check status.

To tear down the lab:

```bash
docker compose -f deploy/docker-compose.yml down -v
```

---

## Building & Running from Source

### 1. Build Binaries

Requires **Go 1.23+** (pure Go, `CGO_ENABLED=0` compatible):

```bash
CGO_ENABLED=0 go build -o bin/vauban-server ./cmd/vauban-server
CGO_ENABLED=0 go build -o bin/vauban-ctl    ./cmd/vauban-ctl
CGO_ENABLED=0 go build -o bin/starfort      ./cmd/starfort
CGO_ENABLED=0 go build -o bin/sapper        ./cmd/sapper
```

### 2. Bootstrap Offline Admin Key & Internal PKI

```bash
# 1. On your OFFLINE ADMIN WORKSTATION, generate the Ed25519 signing keypair.
#    Keep admin_ed25519.key strictly offline; copy only admin_ed25519.pub to servers/agents.
./bin/vauban-ctl keygen -pub ./admin_ed25519.pub -key ./admin_ed25519.key

# 2. Bootstrap the offline Root CA, 90-day Intermediate Issuing CA, and server TLS 1.3 cert
#    (admin_ed25519.key is NEVER generated by pki bootstrap by default):
./bin/vauban-server pki bootstrap \
  -out-dir ./pki \
  -server-cn vauban-server.internal \
  -server-dns localhost,vauban-server.internal \
  -server-ips 127.0.0.1

# 3. Issue short-lived 24h ECDSA P-256 client certificates from the Intermediate Issuing CA
#    and move ./pki/ca.key into offline cold storage:
./bin/vauban-server pki issue \
  -ca-cert ./pki/issuing_ca.crt -ca-key ./pki/issuing_ca.key \
  -role role:starfort -cn starfort-prod-01 \
  -cert ./pki/starfort-prod-01.crt -key ./pki/starfort-prod-01.key

./bin/vauban-server pki issue \
  -ca-cert ./pki/issuing_ca.crt -ca-key ./pki/issuing_ca.key \
  -role role:sapper -cn sapper-eu-01 \
  -cert ./pki/sapper-eu-01.crt -key ./pki/sapper-eu-01.key

# (When rotating the 90-day Intermediate Issuing CA later from your offline Root CA):
# ./bin/vauban-server pki intermediate -ca-cert ./pki/ca.crt -ca-key ./offline/ca.key \
#   -cert ./pki/issuing_ca.crt -key ./pki/issuing_ca.key -force
```

> Agents (`starfort` and `sapper`) automatically renew and hot-reload their 24h certificates over mTLS when `< 1/3` lifetime remains—no daemon restart or online Root CA key required.

### 3. Start `vauban-server`

```bash
umask 0077
openssl rand -hex 32 > ./admin.token

# Default: air-gapped offline signing mode (-mode offline; server holds zero signing keys).
# Optional: pass -admin-tls-cert / -admin-tls-key to serve the admin listener over TLS 1.3 HTTPS.
./bin/vauban-server serve \
  -mode offline \
  -db vauban.db \
  -agent-listen 0.0.0.0:8443 \
  -admin-listen 127.0.0.1:9444 \
  -admin-token-file ./admin.token \
  -ca-cert ./pki/ca.crt \
  -issuing-ca-cert ./pki/issuing_ca.crt \
  -issuing-ca-key ./pki/issuing_ca.key \
  -server-cert ./pki/server.crt \
  -server-key ./pki/server.key \
  -admin-ed25519-pub ./admin_ed25519.pub

# Opt-in active mode (pull-only signed order dispatch via POST /api/v1/admin/remediations/dispatch;
# requires 0600/0400 permissions on admin_ed25519.key):
# ./bin/vauban-server serve ... -mode active -admin-ed25519-key ./admin_ed25519.key
```

### 4. Configure & Run `starfort` (Internal Host)

Create `/etc/vauban/starfort.json` (`chmod 0600` or `0400`):

```json
{
  "server_url": "https://vauban-server.internal:8443",
  "ca_cert_path": "/etc/vauban/ca.crt",
  "client_cert_path": "/etc/vauban/starfort-prod-01.crt",
  "client_key_path": "/etc/vauban/starfort-prod-01.key",
  "admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
  "nonce_state_path": "/var/lib/vauban-starfort/nonces.json",
  "poll_interval_seconds": 30,
  "poll_jitter_fraction": 0.2,
  "allowlist": {
    "allowed_services": ["nginx.service", "sshd.service"],
    "allowed_packages": ["openssl", "openssh-server"],
    "allowed_firewall_ports": [5432, 9090],
    "package_manager": "apt",
    "firewall_backend": "iptables"
  }
}
```

> Note: `nonce_state_path` is mandatory whenever `-read-only=false` is used so single-use task/nonce replay protection persists across restarts.

```bash
# Default safe mode: inventory-only (--read-only=true rejects all remediation tasks)
./bin/starfort -config /etc/vauban/starfort.json -read-only=true
```

### 5. Configure & Run `sapper` (External Perimeter VPS)

Derive the deterministic per-domain `_vauban-verify.<your-domain>` DNS `TXT` token from your local HMAC secret using `vauban-ctl dns-token` (publishing one domain's TXT token never exposes the secret or any other domain's token), publish it in DNS, and create `/etc/vauban/sapper.json` (`chmod 0600` or `0400`):

```bash
umask 0077
openssl rand -hex 32 > ./ownership.secret
./bin/vauban-ctl dns-token -secret-file ./ownership.secret -domain edge.example.com
# -> _vauban-verify.edge.example.com TXT "vauban-verify=<32-hex-hmac>"
```

```json
{
  "server_url": "https://vauban-server.example.net:8443",
  "server_name": "vauban-server.internal",
  "ca_cert_path": "/etc/vauban/ca.crt",
  "client_cert_path": "/etc/vauban/sapper-eu-01.crt",
  "client_key_path": "/etc/vauban/sapper-eu-01.key",
  "allowed_targets": ["edge.example.com", "*.app.example.com"],
  "ownership_txt_token": "<paste-hex-secret-from-ownership.secret>",
  "max_concurrency": 4,
  "requests_per_second": 5.0
}
```

```bash
./bin/sapper -config /etc/vauban/sapper.json
```

### 6. Review Findings, Sign Remediations Offline, & Revoke Certificates with `vauban-ctl`

```bash
# 1. Inspect correlated open findings and recommended commands
./bin/vauban-ctl findings \
  -server http://127.0.0.1:9444 \
  -token-file ./admin.token

# 2. Sign an approved remediation task offline with your local Ed25519 private key
./bin/vauban-ctl sign \
  -key ./admin_ed25519.key \
  -agent starfort-prod-01 \
  -action ACTION_APPLY_FIREWALL_RULE \
  -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port 9090 \
  -out signed-task.json

# 3. Inspect & cryptographically verify the signed payload locally
./bin/vauban-ctl inspect -file signed-task.json -pub ./admin_ed25519.pub

# 4. Submit the pre-signed payload to vauban-server
./bin/vauban-ctl submit \
  -file signed-task.json \
  -server http://127.0.0.1:9444 \
  -token-file ./admin.token

# 5. Immediately revoke a compromised agent certificate by serial number
./bin/vauban-ctl revoke \
  -serial 7f3a91c0... \
  -reason "decommissioned sapper VPS" \
  -server http://127.0.0.1:9444 \
  -token-file ./admin.token
```

---

## Production Hardening, Releases & Security Policy

- **Hardened `systemd` Units**: See [`deploy/systemd/`](deploy/systemd/) (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, empty `CapabilityBoundingSet` in read-only mode, [`vauban-server-active.override.conf`](deploy/systemd/vauban-server-active.override.conf) for opt-in `-mode active` pull-only order dispatch with `ReadOnlyPaths=/etc/vauban`, and [`vauban-starfort-remediation.override.conf`](deploy/systemd/vauban-starfort-remediation.override.conf) keeping `ReadOnlyPaths=/etc/vauban` and stripping `CAP_SYS_ADMIN` / `CAP_SYS_MODULE` / `CAP_SYS_PTRACE` when `-read-only=false` is enabled).
- **Automated Static Releases (`CGO_ENABLED=0`)**: Pushing a version tag (e.g. `git tag v0.1.0 && git push origin v0.1.0`) triggers [`.goreleaser.yaml`](.goreleaser.yaml) via GitHub Actions to publish stripped static `linux/amd64` and `linux/arm64` binaries (`vauban-server`, `starfort`, `sapper`, `vauban-ctl`) with `SHA-256` checksums.
- **Vulnerability Disclosure & License**: See [`SECURITY.md`](SECURITY.md) for threat-boundary reporting guidelines and [`LICENSE`](LICENSE) (`Apache-2.0`).
- **Run Full Test & Vulnerability Suite**:

```bash
go vet ./...
go test -race -cover ./...
govulncheck ./...
```
