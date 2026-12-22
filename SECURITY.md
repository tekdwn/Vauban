# Security Policy

## Threat Model & Security Boundaries

**Vauban** is designed around a **zero-implicit-trust** model where compromise of any individual component must remain contained and must not cross architectural trust boundaries (documented in [`ARCHITECTURE.md`](ARCHITECTURE.md)):

1. **Compromised External `sapper` Node**:
   - `sapper` runs on untrusted external cloud VPS infrastructure.
   - Any flaw allowing a `role:sapper` client certificate to read internal host inventories, enumerate internal hostnames/loopback ports, access `/api/v1/starfort/*` or `/api/v1/admin/*`, overwrite completed audit reports, or permanently suppress/falsify findings via timestamp manipulation is treated as a **High/Critical** vulnerability.

2. **Compromised `vauban-server` Control Plane**:
   - `vauban-server` never holds the administrator Ed25519 private signing key (`admin_ed25519.key`) or the Root CA private key (`ca.key`).
   - Any flaw allowing a compromised `vauban-server` to execute unsigned, expired, replayed, or arbitrary shell commands on `starfort` nodes—or to coerce `sapper` nodes into scanning domains/IPs outside `sapper`'s local `allowed_targets` and `_vauban-verify.<domain>` DNS TXT ownership proof (including via DNS rebinding to internal/IANA special-use/cloud IMDS ranges or HTTP redirects)—is treated as a **Critical** vulnerability.

3. **Signing Workstation & Admin Plane Isolation**:
   - Any flaw allowing server-controlled telemetry/findings to inject shell syntax or raw terminal escape sequences into `vauban-ctl` output or dashboard clipboard helpers, or allowing unauthenticated/CSRF/DNS-rebinding access to `/api/v1/admin/*`, is treated as a **High** vulnerability.

4. **Inbound Attack Surface**:
   - Any change introducing an inbound listening control socket on `starfort` or `sapper` violates Invariant 1 and is treated as a security regression.

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `main` / latest `0.x` release | Yes |
| Older `0.x` snapshots | Best effort (upgrade to latest recommended) |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues or public Pull Requests.**

Instead, please use **GitHub Private Vulnerability Reporting**:

1. Open **[Report a vulnerability](https://github.com/tekdwn/Vauban/security/advisories/new)** on this repository.
2. Include:
   - Affected component(s) (`vauban-server`, `starfort`, `sapper`, `vauban-ctl`, `pkg/crypto`, `pkg/protocol`, or `web/`).
   - Which security invariant or trust boundary is affected.
   - Minimal reproduction steps or proof-of-concept test case.

### Disclosure Timeline

- **Initial acknowledgment**: within **72 hours**.
- **Triage & remediation plan**: within **7 days**.
- **Coordinated disclosure**: once a fix and regression test are released on `main` and tagged.
