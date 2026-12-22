# Vauban Deployment & Local 3-Node Lab

This directory provides production-hardened `systemd` units and a local 3-node Docker Compose lab exercising the full inside-out correlation and offline Ed25519 signing workflow.

## 1. Hardened `systemd` Units (`deploy/systemd/`)

- `vauban-server.service`: Runs the control plane with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, and empty `CapabilityBoundingSet`. **Never place `admin_ed25519.key` on the `vauban-server` host.**
- `vauban-starfort.service`: Runs `starfort` unprivileged (`vauban-starfort`) with `-read-only=true` by default under `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and read-only `/etc/vauban`.
- `vauban-starfort-remediation.override.conf`: Optional `systemd` drop-in enabling `-read-only=false` while preserving `ProtectSystem=strict`, `ReadOnlyPaths=/etc/vauban`, `NoNewPrivileges=yes`, and stripping `CAP_SYS_ADMIN` / `CAP_SYS_MODULE` / `CAP_SYS_PTRACE`.
- `vauban-sapper.service`: Runs `sapper` on an untrusted external VPS with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `RestrictAddressFamilies=AF_INET AF_INET6`.

## 2. Local 3-Node Docker Compose Lab

Start the entire 3-node topology (`vauban-server`, `starfort`, `sapper`) with automatic two-tier CA & offline Ed25519 key bootstrapping:

```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

> **Windows + WSL2 Note:** If Docker runs inside WSL2 without Docker Desktop, keep a WSL2 shell open while browsing so Windows does not suspend the idle WSL2 VM after 15 seconds.

Open the dark-mode operational console at **`http://127.0.0.1:9444`**. You will be prompted by the Operator Authentication Gate — enter the lab Admin Bearer Token:

```text
vauban-lab-admin-token-2026
```

Within ~5–10 seconds, you will see:
- **Topology & Diff Matrix**: `starfort-lab-01` listening on `127.0.0.1:5432` (Loopback Bound), `0.0.0.0:8080` & `0.0.0.0:8444` (Intended Public), and `0.0.0.0:9090` (**UNEXPECTED EXPOSURE** highlighted in red because `sapper-lab-01` confirmed external reachability while policy only marks `8080, 8444` as `intended_public`).
- **TLS & Header Posture**:
  - `172.29.20.20:8444`: Negotiated TLS 1.3 with a 10-day self-signed certificate (`<= 14d` expiry alert + unverified chain drift) and missing `HSTS` / `CSP`.
  - `172.29.20.20:8080` & `:9090`: Missing baseline HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`) and exposed `Server: lab-httpd/1.0` / `internal-metrics/0.9` version banners.
- **Network Isolation**: `sapper` sits strictly on `perimeter_net` (`172.29.20.0/24`) and cannot reach the admin API bound on `internal_net` (`172.28.10.10:9444`).

### Reviewing Findings & Offline Signing with `vauban-ctl`

Run `vauban-ctl` using `--no-deps` and the isolated `operator_keys` volume (which is never mounted on `vauban-server`):

```bash
# 1. List open correlated findings and recommended offline sign commands
docker compose -f deploy/docker-compose.yml run --rm --no-deps \
  -v vauban-lab_operator_keys:/keys:ro \
  --entrypoint /usr/local/bin/vauban-ctl lab-seed \
  findings -server http://172.28.10.10:9444 -token-file /keys/admin.token

# 2. Sign an allowlisted remediation task offline and submit to vauban-server
#    (In default STARFORT_READ_ONLY=true mode, starfort verifies and rejects the task.)
docker compose -f deploy/docker-compose.yml run --rm --no-deps \
  -v vauban-lab_operator_keys:/keys:ro \
  --entrypoint /usr/local/bin/vauban-ctl lab-seed \
  sign -key /keys/admin_ed25519.key \
       -agent starfort-lab-01 \
       -action ACTION_APPLY_FIREWALL_RULE \
       -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port 9090 \
       -server http://172.28.10.10:9444 -token-file /keys/admin.token -submit
```

### Testing Full Live Remediation & Automatic `sapper` Re-Verification

To switch `starfort` from read-only inventory mode into active allowlisted remediation mode (`iptables`) and watch the exposure finding automatically turn **`resolved`** after `sapper` re-probes port `9090`:

```bash
STARFORT_READ_ONLY=false docker compose -f deploy/docker-compose.yml up -d starfort

# Now sign & submit a fresh Ed25519 remediation task for TCP/9090:
docker compose -f deploy/docker-compose.yml run --rm --no-deps \
  -v vauban-lab_operator_keys:/keys:ro \
  --entrypoint /usr/local/bin/vauban-ctl lab-seed \
  sign -key /keys/admin_ed25519.key \
       -agent starfort-lab-01 \
       -action ACTION_APPLY_FIREWALL_RULE \
       -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port 9090 \
       -server http://172.28.10.10:9444 -token-file /keys/admin.token -submit
```
