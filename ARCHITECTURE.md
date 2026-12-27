# Vauban Architecture & Security Invariants

**Vauban** is a self-hosted security posture and Purple Team orchestration platform written in Go (`1.23+`). It correlates internal host/network inventory with external perimeter exposure while enforcing strict cryptographic and architectural boundaries so that compromise of any single component—including the central control plane or an external vantage point—cannot escalate into arbitrary remote code execution or unauthorized scanning.

---

## 1. Monorepo Structure & Component Roles

```text
Vauban/
├── cmd/
│   ├── vauban-server/   # Central control plane, correlation engine, and REST/web server
│   ├── vauban-ctl/      # Offline/workstation admin CLI for local Ed25519 task signing
│   ├── starfort/        # Internal defensive agent (inventory + signed defensive actions)
│   └── sapper/          # External perimeter auditing agent (non-destructive exposure checks)
├── deploy/              # Hardened systemd units and 3-node Docker Compose lab
├── pkg/
│   ├── protocol/        # Shared data models, JSON schemas, and strongly typed task definitions
│   └── crypto/          # Internal CA helpers, TLS 1.3 mTLS builders, Ed25519 signing/verification
├── web/                 # Embedded frontend dashboard (via Go embed.FS)
├── ARCHITECTURE.md      # Non-negotiable architectural and security invariants
└── go.mod
```

### Component Summary

| Component | Deployment Zone | Primary Responsibilities |
| :--- | :--- | :--- |
| **`cmd/vauban-server`** | Private administrative network | Terminates TLS 1.3 mTLS agent connections, enforces certificate-role routing isolation, queues tasks, correlates `starfort` internal inventory against `sapper` perimeter observations, and serves the REST API and embedded `web/` dashboard. |
| **`cmd/starfort`** | Internal hosts / segments | Collects read-only local asset and listening-port inventory, polls `vauban-server` for tasks, and executes only compiled, strongly typed defensive actions signed by an offline administrator Ed25519 key. |
| **`cmd/sapper`** | External VPS / perimeter vantage | Polls `vauban-server` for perimeter audit jobs, independently validates target scope and domain ownership, and performs rate-limited, non-destructive TCP, TLS, and HTTP header checks. |
| **`pkg/protocol`** | Shared library | Defines versioned wire DTOs, JSON schemas, typed action/audit enums, and strict validation rules shared across binaries. |
| **`pkg/crypto`** | Shared library | Implements internal X.509 CA helpers, TLS 1.3-only `tls.Config` builders, certificate `OrganizationalUnit` role extraction, and Ed25519 canonical task signature creation/verification. |
| **`web/`** | Embedded into `vauban-server` | Static UI assets bundled directly into the server binary via `embed.FS` to eliminate runtime external asset dependencies. |

---

## 2. Trust Model & Threat Assumptions

Vauban assumes a **defense-in-depth / zero-implicit-trust** threat model:

1. **`sapper` runs in an untrusted environment** (external cloud VPS). An attacker who compromises a `sapper` host steals its client certificate and local memory. That attacker **must not** be able to query internal asset inventory, push malicious tasks, or pivot inbound to internal hosts.
2. **`vauban-server` is high-value but not omnipotent**. Even if `vauban-server` is compromised, an attacker **must not** gain arbitrary shell execution on internal `starfort` nodes (in the default `offline` signing mode `vauban-server` holds zero Ed25519 private signing keys, and even when operators explicitly opt into `active` pull-only order dispatch mode, `starfort` contains no arbitrary command interpreter and enforces its own local `-read-only` flag and `/etc/vauban/starfort.json` target allowlist) nor turn `sapper` nodes into arbitrary offensive scanners against third-party targets (because `sapper` enforces local allowlists, DNS ownership proofs, rate limits, and non-destructive check primitives).
3. **Internal networks do not accept inbound connections from the control plane or external agents**. Firewalls around protected segments remain closed to inbound management ports.

```
   External Untrusted VPS                Private Admin Network               Internal Protected Hosts
  ┌──────────────────────┐              ┌──────────────────────┐             ┌──────────────────────┐
  │       sapper         │  Outbound    │    vauban-server     │   Outbound  │       starfort       │
  │  cert OU=role:sapper ├─────────────►│  TLS 1.3 mTLS Router │◄────────────┤ cert OU=role:starfort│
  │                      │  HTTPS Pull  │  Correlation + Web   │  HTTPS Pull │                      │
  └──────────┬───────────┘              └──────────────────────┘             └──────────┬───────────┘
             │                                                                          │
             ▼                                                                          ▼
   Local CIDR/Domain Allowlist                                                Offline Admin Ed25519
   + DNS TXT Ownership Proof                                                  Public Key Verification
   + Rate Limiter (Non-destructive)                                           + Compiled Action Enum
```

---

## 3. Non-Negotiable Security Invariants

Every pull request, package API, and configuration schema in Vauban must uphold the following four invariants. Any feature or shortcut that violates an invariant is rejected by design.

### Invariant 1: Pull-Only Communication

* **Rule**: Agents (`starfort` and `sapper`) always initiate outbound HTTPS connections to `vauban-server` to poll for tasks and submit telemetry/results. `vauban-server` **never** initiates inbound network connections to agents.
* **Implications & Enforcement**:
  * Neither `starfort` nor `sapper` listens on a network socket for remote control or RPC commands.
  * Internal host firewalls require zero inbound rules for Vauban operation; only outbound TLS 1.3 egress to `vauban-server` is needed.
  * Task delivery uses authenticated long-polling or bounded interval polling over agent-initiated HTTPS requests.
  * Server-side configuration models in `pkg/protocol` and `cmd/vauban-server` must never accept or store agent callback URLs, SSH credentials, or inbound agent endpoints.

### Invariant 2: Strict mTLS & Role Separation

* **Rule**: All agent-to-server traffic runs over mutually authenticated **TLS 1.3** (`tls.VersionTLS13` minimum, enforced by `pkg/crypto`). Every agent X.509 client certificate encodes its single authorization role in the Subject `OrganizationalUnit` (`OU`) field:
  * `role:starfort` for internal defensive agents
  * `role:sapper` for external perimeter auditing agents
* **Implications & Enforcement**:
  * `vauban-server` requires and verifies client certificates signed by the dedicated Vauban internal CA (`tls.RequireAndVerifyClientCert`).
  * Certificates missing a recognized `role:*` `OU`, or carrying multiple conflicting `role:*` `OU` values, are rejected at the HTTP middleware boundary with `403 Forbidden` before reaching any handler.
  * `vauban-server` enforces strict route-prefix isolation via authentication/authorization middleware:
    * Certificates with `OU=role:sapper` may **only** access `/api/v1/sapper/*` endpoints (polling scoped perimeter tasks and submitting perimeter audit results). They are unconditionally denied access to internal inventory, correlation views, admin APIs, or `/api/v1/starfort/*`.
    * Certificates with `OU=role:starfort` may **only** access `/api/v1/starfort/*` endpoints (submitting local asset/port inventory, polling defensive tasks, and reporting execution receipts).
    * Administrative and `web/` dashboard routes use separate operator authentication on the private admin network and cannot be accessed with agent client certificates.

### Invariant 3: No Arbitrary Command Execution

* **Rule**: `starfort` **never** executes raw shell strings, dynamic scripts, or arbitrary binaries supplied over the network. Any state-changing defensive task executed by `starfort` must map to a compiled Go enum of strongly typed actions, pass `starfort`'s local read-only allowlist, and carry a valid cryptographic signature verified against a locally pinned administrator **Ed25519** public key.
* **Control-Plane Signing Modes (`offline` vs. `active`)**:
  * **`offline` mode (default, strict air-gap)**: `vauban-server` holds zero Ed25519 private signing keys (`-admin-ed25519-key` is rejected at startup, and `POST /api/v1/admin/remediations/dispatch` returns `403 Forbidden`). Tasks must be signed on an offline/workstation machine via `vauban-ctl sign` and submitted pre-signed.
  * **`active` mode (opt-in pull-only order dispatch)**: Operators may explicitly start `vauban-server` with `-mode active -admin-ed25519-key <0600-pem-path>` so authenticated operators can queue Ed25519-signed typed remediation orders via `POST /api/v1/admin/remediations/dispatch` for `starfort` to **pull** over TLS 1.3 mTLS. Communication remains 100% pull-only (zero inbound connections to hosts), zero shell/arbitrary execution exists, and each `starfort` host's local `-read-only` flag and `/etc/vauban/starfort.json` allowlist remain absolute final guardrails.
* **Implications & Enforcement**:
  * `pkg/protocol` defines a closed set (typed enum) of defensive action types with strictly validated, structured parameter structs (no `cmd`, `shell`, `script`, or `args []string` pass-through fields).
  * In `cmd/starfort`, read-only telemetry collection (asset metadata, listening port inventory, and reported local remediation capabilities) uses native OS APIs / `/proc` / platform syscalls rather than shell pipelines.
  * Defensive tasks include canonicalized metadata (task ID, target agent identity, replay nonce, typed action identifier, structured parameters, issuance timestamp, and expiration timestamp) signed with the administrator Ed25519 private key (offline by default via `vauban-ctl`, or on `vauban-server` only when `-mode active` is explicitly configured).
  * Before executing any defensive action, `starfort` independently verifies via `pkg/crypto` and its local executor:
    1. Local `-read-only` mode is disabled (`-read-only=false`) and persistent `nonce_state_path` is configured.
    2. The Ed25519 signature over the canonical task payload against its locally configured admin public key.
    3. Task freshness (non-expired TTL) and replay protection (seen task ID / nonce tracking).
    4. Target binding (the signed task is explicitly addressed to that `starfort` agent identity).
    5. Exact match of the action identifier and target service/package/port against the compiled enum and local `/etc/vauban/starfort.json` allowlist.

### Invariant 4: Safe & Scoped Perimeter Auditing

* **Rule**: `sapper` acts strictly as a safe, non-destructive perimeter auditor and independently enforces target authorization locally—never blindly trusting targets dispatched by `vauban-server`.
* **Implications & Enforcement**:
  * **Local Scope Allowlist**: `sapper` loads a local, read-only configuration allowlist of permitted target domains and CIDR blocks (`netip.Prefix`). Any task from `vauban-server` targeting a host, IP, or resolved DNS address outside this local allowlist (including via DNS rebinding or HTTP redirects) is refused prior to socket connection.
  * **DNS TXT Ownership Verification**: Before probing any domain name, `sapper` queries DNS and verifies the presence of a deterministic Vauban ownership `TXT` token authorizing auditing of that domain. If the `TXT` record is absent, mismatched, or fails resolution, `sapper` aborts the audit for that domain.
  * **Strict Rate-Limiting**: `sapper` enforces local token-bucket concurrency and request-rate ceilings (global and per-target) that cannot be overridden by task parameters from `vauban-server`.
  * **Non-Destructive Check Primitives Only**: `sapper` implements only passive/benign verification checks:
    1. **TCP port reachability** (bounded connection handshake + immediate clean close; no fuzzing or exploit payloads).
    2. **TLS configuration audit** (protocol version support, cipher suite negotiation, certificate chain validity, expiration, and SAN inspection).
    3. **HTTP security headers audit** (safe `HEAD` / `GET` request inspecting headers such as `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` without following cross-scope redirects or submitting state-mutating payloads).

---

## 4. Invariant Verification Checklist for Future Changes

Before merging new packages or endpoints into Vauban, verify:

- [ ] **No inbound agent listeners**: Does any change introduce `net.Listen` or an inbound control socket in `cmd/starfort` or `cmd/sapper`? (Must be **No**.)
- [ ] **TLS 1.3 + OU enforcement**: Do all server listeners enforce `MinVersion: tls.VersionTLS13`, client CA verification, and middleware isolation locking `role:sapper` strictly to `/api/v1/sapper/*`? (Must be **Yes**.)
- [ ] **Zero shell pass-through & Ed25519 + local allowlist verification**: Are all `starfort` actions compiled typed enums verified against the pinned Ed25519 public key with expiry, replay checks, and local `starfort.json` allowlist enforcement (with zero private signing keys on `vauban-server` in default `offline` mode), and zero raw command/shell execution paths? (Must be **Yes**.)
- [ ] **Independent `sapper` guardrails**: Does `sapper` check its local domain/CIDR allowlist (pre- and post-DNS resolution), verify the DNS `TXT` ownership token, apply local rate limits, and restrict probes to TCP reachability, TLS handshake audit, and HTTP security header inspection? (Must be **Yes**.)
