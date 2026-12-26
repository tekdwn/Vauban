/* Vauban Embedded Security-Ops Console — Zero-CDN Strict-CSP Client */
(function () {
  "use strict";

  const TOKEN_STORAGE_KEY = "vauban_admin_bearer_token";
  const RING_CIRCUMFERENCE = 301.59;

  // Protocol-aligned validation patterns (mirrors pkg/protocol/validation.go)
  const SAFE_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;
  const SAFE_KEYPATH_RE = /^[a-zA-Z0-9._][a-zA-Z0-9._/-]{0,127}$/;
  const SYSTEMD_UNIT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}\.(service|socket|timer|target|mount|path)$/;
  const PKG_NAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9.+_-]{0,125}[a-zA-Z0-9])?$/;
  const PKG_VERSION_RE = /^[0-9]([a-zA-Z0-9.+:~_-]{0,61}[a-zA-Z0-9])?$/;
  const CIDR_RE = /^[0-9a-fA-F:.]+\/[0-9]{1,3}$/;
  const HEX_SERIAL_RE = /^(0x)?[0-9a-fA-F]{1,80}$/;
  const SHELL_META_RE = /[;|&$`()<>\\'"!*?[\]{}#\s\x00-\x1f\x7f]/;

  const VIEW_TITLES = {
    overview: "Overview",
    topology: "Topology & Diff",
    posture: "TLS & Headers",
    remediation: "Remediation",
    inventory: "Host Inventory",
    pki: "PKI & CRL",
  };

  const SEVERITY_RANK = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
  };

  const state = {
    token: "",
    authenticated: false,
    syncing: false,
    activeTab: "overview",
    activeSheet: "",
    inventorySubTab: "sockets",
    agents: [],
    inventories: [],
    policies: [],
    jobs: [],
    reports: [],
    findings: [],
    tasks: [],
    revocations: [],
    portFilter: "all",
    findingFilter: "open",
    selectedInventoryAgent: "",
    queries: {
      topology: "",
      posture: "",
      remediation: "",
      inventory: "",
      pki: "",
    },
    builderCommand: "",
    timerId: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    const str = val === null || val === undefined ? "" : String(val);
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(iso) {
    if (!iso) {
      return "—";
    }
    return String(iso).replace("T", " ").slice(0, 19);
  }

  function fmtRelativeAge(iso) {
    if (!iso) {
      return "never";
    }
    const ts = new Date(iso).getTime();
    if (Number.isNaN(ts)) {
      return fmtTime(iso);
    }
    const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (sec < 60) {
      return sec + "s ago";
    }
    if (sec < 3600) {
      return Math.floor(sec / 60) + "m ago";
    }
    if (sec < 86400) {
      return Math.floor(sec / 3600) + "h ago";
    }
    return Math.floor(sec / 86400) + "d ago";
  }

  function hasShellMeta(str) {
    return SHELL_META_RE.test(String(str || ""));
  }

  function isValidCIDR(val) {
    const s = String(val || "").trim();
    if (!s || hasShellMeta(s) || !CIDR_RE.test(s)) {
      return false;
    }
    const slashIdx = s.indexOf("/");
    const hostPart = s.slice(0, slashIdx);
    const prefix = parseInt(s.slice(slashIdx + 1), 10);
    if (Number.isNaN(prefix) || prefix < 0) {
      return false;
    }
    if (hostPart.indexOf(":") !== -1) {
      return prefix <= 128;
    }
    const octets = hostPart.split(".");
    if (octets.length !== 4 || prefix > 32) {
      return false;
    }
    return octets.every(function (o) {
      if (!/^[0-9]{1,3}$/.test(o)) {
        return false;
      }
      const n = parseInt(o, 10);
      return n >= 0 && n <= 255;
    });
  }

  /* =========================================================================
     Toast Notifications & Persistent Sync Error Bar
     ========================================================================= */
  function showToast(message, tone) {
    const stack = $("toast-stack");
    if (!stack || !message) {
      return;
    }
    const kind = tone || "ok";
    const dotClass =
      kind === "danger" ? "dot-danger" : kind === "warn" ? "dot-warn" : kind === "info" ? "dot-neutral" : "dot-ok";

    const toast = document.createElement("div");
    toast.className = "toast toast-" + kind;
    toast.setAttribute("role", kind === "danger" ? "alert" : "status");
    toast.innerHTML =
      '<div class="toast-left">' +
      '<span class="status-dot ' +
      dotClass +
      '"></span>' +
      "<span>" +
      esc(message) +
      "</span>" +
      "</div>" +
      '<button type="button" class="icon-btn toast-close" aria-label="Dismiss notification">&times;</button>';

    const removeToast = function () {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    };

    const closeBtn = toast.querySelector(".toast-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", removeToast);
    }

    stack.appendChild(toast);
    while (stack.children.length > 4) {
      stack.removeChild(stack.firstChild);
    }
    window.setTimeout(removeToast, kind === "danger" ? 6500 : 4200);
  }

  function setSyncError(msg) {
    const bar = $("sync-error-bar");
    const txt = $("sync-error-text");
    if (!msg) {
      txt.textContent = "";
      bar.classList.add("hidden");
      return;
    }
    txt.textContent = msg;
    bar.classList.remove("hidden");
  }

  /* =========================================================================
     Authentication Modal & Connection Indicator
     ========================================================================= */
  function setConnectionStatus(tone, label, syncClock) {
    const dot = $("conn-dot");
    const txt = $("conn-label");
    dot.className = "status-dot dot-" + tone;
    txt.textContent = label;
    if (syncClock !== undefined) {
      $("last-sync-time").textContent = syncClock;
    }
  }

  function showAuthModal(errMsg) {
    closeAllSheets();
    closeMobileSidebar();
    const modal = $("auth-modal");
    const errEl = $("auth-modal-error");
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    modal.classList.remove("hidden");
    setConnectionStatus("warn", "Locked", "--:--:--");
    window.setTimeout(function () {
      $("auth-token-field").focus();
    }, 30);
  }

  function hideAuthModal() {
    $("auth-modal").classList.add("hidden");
    $("auth-modal-error").textContent = "";
    $("auth-modal-error").classList.add("hidden");
  }

  /* =========================================================================
     API Transport & Control-Plane Sync
     ========================================================================= */
  async function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    const tok = opts.overrideToken !== undefined ? opts.overrideToken : state.token;
    if (tok) {
      headers["Authorization"] = "Bearer " + tok;
    }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await resp.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { error: text };
      }
    }
    if (!resp.ok) {
      const err = new Error(data.error || "HTTP " + resp.status + " on " + path);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function refreshAll(overrideToken, manualNotify) {
    const candidateToken = overrideToken !== undefined ? overrideToken : state.token;
    if (!candidateToken) {
      renderAllViews();
      showAuthModal("");
      return false;
    }
    if (state.syncing) {
      return false;
    }

    state.syncing = true;
    $("refresh-btn").classList.add("is-syncing");

    try {
      const [agentsRes, invRes, polRes, jobsRes, repRes, findRes, tasksRes, revRes] = await Promise.all([
        apiFetch("/api/v1/admin/agents", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/inventories", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/policies", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/jobs", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/reports", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/findings", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/tasks", { overrideToken: candidateToken }),
        apiFetch("/api/v1/admin/revocations", { overrideToken: candidateToken }),
      ]);

      state.token = candidateToken;
      state.authenticated = true;
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, candidateToken);

      state.agents = agentsRes.agents || [];
      state.inventories = invRes.inventories || [];
      state.policies = polRes.policies || [];
      state.jobs = jobsRes.jobs || [];
      state.reports = repRes.reports || [];
      state.findings = findRes.findings || [];
      state.tasks = tasksRes.tasks || [];
      state.revocations = revRes.revocations || [];

      if (!state.selectedInventoryAgent && state.inventories.length > 0) {
        state.selectedInventoryAgent = state.inventories[0].agent_id;
      }

      hideAuthModal();
      setSyncError("");
      setConnectionStatus("ok", "Connected", new Date().toISOString().slice(11, 19) + " UTC");

      syncDatalistsAndPresets();
      renderAllViews();

      if (manualNotify) {
        showToast("Synced telemetry with Vauban control plane.", "ok");
      }
      return true;
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        state.authenticated = false;
        renderAllViews();
        showAuthModal("Authentication rejected: " + err.message);
        return false;
      }
      setConnectionStatus("danger", "Sync Error");
      setSyncError("Control-plane sync failed: " + err.message);
      return false;
    } finally {
      state.syncing = false;
      $("refresh-btn").classList.remove("is-syncing");
    }
  }

  /* =========================================================================
     Shared Helpers & Autocomplete Datalists
     ========================================================================= */
  function isLoopbackAddr(addr) {
    return addr === "127.0.0.1" || addr === "::1" || (addr && addr.indexOf("127.") === 0);
  }

  function knownStarfortIDs() {
    const ids = new Set();
    state.agents.forEach(function (a) {
      if (a.role === "role:starfort" && a.agent_id) {
        ids.add(a.agent_id);
      }
    });
    state.inventories.forEach(function (inv) {
      if (inv.agent_id) {
        ids.add(inv.agent_id);
      }
    });
    state.policies.forEach(function (p) {
      if (p.agent_id) {
        ids.add(p.agent_id);
      }
    });
    return Array.from(ids).sort();
  }

  function syncDatalistsAndPresets() {
    const starfortIDs = knownStarfortIDs();
    $("starfort-agents-datalist").innerHTML = starfortIDs
      .map(function (id) {
        return '<option value="' + esc(id) + '"></option>';
      })
      .join("");

    // Ensure builder has a sensible real agent ID once telemetry arrives
    const bldAgent = $("bld-agent");
    if (starfortIDs.length > 0 && (!bldAgent.value || (bldAgent.value === "starfort-01" && starfortIDs.indexOf("starfort-01") === -1))) {
      bldAgent.value = starfortIDs[0];
    }

    // Collect systemd units across inventories for reload autocomplete
    const unitNames = new Set(["nginx.service", "caddy.service", "haproxy.service", "postgresql.service", "sshd.service"]);
    state.inventories.forEach(function (inv) {
      (inv.systemd_units || []).forEach(function (u) {
        if (u.name && SYSTEMD_UNIT_RE.test(u.name)) {
          unitNames.add(u.name);
        }
      });
    });
    $("systemd-units-datalist").innerHTML = Array.from(unitNames)
      .sort()
      .slice(0, 60)
      .map(function (u) {
        return '<option value="' + esc(u) + '"></option>';
      })
      .join("");

    // Populate Policy sheet agent quick-picker
    const polWrap = $("pol-agent-picker-wrap");
    const polSel = $("pol-agent-select");
    if (starfortIDs.length > 0) {
      polWrap.classList.remove("hidden");
      polSel.innerHTML =
        '<option value="">Select an existing starfort agent...</option>' +
        starfortIDs
          .map(function (id) {
            return '<option value="' + esc(id) + '">' + esc(id) + "</option>";
          })
          .join("");
    } else {
      polWrap.classList.add("hidden");
    }

    // Populate Enqueue Audit Job target presets
    const targetPresets = [];
    const seenTargets = new Set();
    state.policies.forEach(function (p) {
      const portsCSV = (p.intended_public_ports || []).length ? p.intended_public_ports.join(",") : "80,443";
      (p.external_targets || []).forEach(function (t) {
        const key = String(t).toLowerCase();
        if (!seenTargets.has(key)) {
          seenTargets.add(key);
          targetPresets.push({ target: t, ports: portsCSV, label: t + " (" + p.agent_id + ")" });
        }
      });
    });
    state.reports.forEach(function (r) {
      const key = String(r.target_host || "").toLowerCase();
      if (key && !seenTargets.has(key)) {
        seenTargets.add(key);
        const portsCSV = (r.port_results || []).map(function (pr) {
          return pr.port;
        }).join(",") || "80,443";
        targetPresets.push({ target: r.target_host, ports: portsCSV, label: r.target_host });
      }
    });

    const jobPreWrap = $("job-presets-wrap");
    const jobPreList = $("job-presets-list");
    if (targetPresets.length > 0) {
      jobPreWrap.classList.remove("hidden");
      jobPreList.innerHTML = targetPresets
        .slice(0, 8)
        .map(function (pr) {
          return (
            '<button type="button" class="filter-chip job-preset-chip" data-preset-target="' +
            esc(pr.target) +
            '" data-preset-ports="' +
            esc(pr.ports) +
            '">' +
            esc(pr.label) +
            "</button>"
          );
        })
        .join("");
    } else {
      jobPreWrap.classList.add("hidden");
      jobPreList.innerHTML = "";
    }
  }

  function buildSignCommandForFinding(f) {
    if (!f || !SAFE_IDENT_RE.test(String(f.agent_id || ""))) {
      return "";
    }
    const portNum = Number(f.port);
    if (f.category === "UNEXPECTED_EXPOSURE") {
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return "";
      }
      return (
        "vauban-ctl sign -key admin_ed25519.key -agent " +
        f.agent_id +
        " -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port " +
        portNum +
        " -submit"
      );
    }
    return "vauban-ctl sign -key admin_ed25519.key -agent " + f.agent_id + " -action ACTION_RELOAD_SERVICE -unit nginx.service -submit";
  }

  function severityBadge(sev) {
    const s = String(sev || "LOW").toUpperCase();
    const cls = s === "CRITICAL" || s === "HIGH" ? "badge-danger" : s === "MEDIUM" ? "badge-warn" : "badge-neutral";
    return '<span class="badge ' + cls + '">' + esc(s) + "</span>";
  }

  function renderAllViews() {
    renderSidebarCountsAndOverview();
    renderTopologyView();
    renderPostureView();
    renderRemediationView();
    renderCommandBuilder();
    renderInventoryView();
    renderPKIView();
  }

  /* =========================================================================
     VIEW 0: Overview & Sidebar Counts
     ========================================================================= */
  function setPostureRing(score, toneClass) {
    const arc = $("posture-ring-arc");
    const clamped = Math.max(0, Math.min(100, score));
    const offset = RING_CIRCUMFERENCE * (1 - clamped / 100);
    arc.setAttribute("class", "gauge-arc " + toneClass);
    arc.setAttribute("stroke-dasharray", String(RING_CIRCUMFERENCE));
    arc.setAttribute("stroke-dashoffset", offset.toFixed(2));
  }

  function renderSidebarCountsAndOverview() {
    const starfortCount = state.agents.filter(function (a) {
      return a.role === "role:starfort";
    }).length;
    const sapperCount = state.agents.filter(function (a) {
      return a.role === "role:sapper";
    }).length;

    const openFindings = state.findings
      .filter(function (f) {
        return f.status === "open";
      })
      .slice()
      .sort(function (a, b) {
        const ra = SEVERITY_RANK[a.severity] !== undefined ? SEVERITY_RANK[a.severity] : 9;
        const rb = SEVERITY_RANK[b.severity] !== undefined ? SEVERITY_RANK[b.severity] : 9;
        return ra - rb;
      });

    const resolvedFindings = state.findings.filter(function (f) {
      return f.status === "resolved";
    });
    const exposures = openFindings.filter(function (f) {
      return f.category === "UNEXPECTED_EXPOSURE";
    }).length;
    const drifts = openFindings.filter(function (f) {
      return f.category === "POSTURE_DRIFT";
    }).length;
    const verifyJobs = state.jobs.filter(function (j) {
      return Boolean(j.triggered_by_task_id);
    }).length;

    let totalSockets = 0;
    let totalPackages = 0;
    state.inventories.forEach(function (inv) {
      totalSockets += (inv.listening_sockets || []).length;
      totalPackages += (inv.packages || []).length;
    });

    // Sidebar Navigation Pills
    const ovBadge = $("badge-tab-overview");
    ovBadge.textContent = String(openFindings.length);
    ovBadge.classList.toggle("nav-pill-alert", openFindings.length > 0);

    $("badge-tab-topology").textContent = String(state.inventories.length || state.reports.length);
    const postureCount = state.reports.reduce(function (acc, r) {
      return acc + ((r.tls_findings || []).length + (r.http_findings || []).length);
    }, 0);
    $("badge-tab-posture").textContent = String(postureCount);

    const remBadge = $("badge-tab-remediation");
    remBadge.textContent = String(openFindings.length);
    remBadge.classList.toggle("nav-pill-alert", openFindings.length > 0);

    $("badge-tab-inventory").textContent = String(state.inventories.length);
    $("badge-tab-pki").textContent = String(state.revocations.length);

    // Inside-Out Pipeline Micro Tags
    $("pipe-starfort").textContent = starfortCount + " starfort";
    $("pipe-policies").textContent = state.policies.length + (state.policies.length === 1 ? " policy" : " policies");
    $("pipe-sapper").textContent = sapperCount + " sapper";

    // Posture Health Ring Gauge
    const verdictPill = $("posture-verdict-pill");
    const verdictDesc = $("posture-verdict-desc");
    const scoreNum = $("posture-score-num");

    if (!state.authenticated) {
      scoreNum.textContent = "--";
      verdictPill.className = "badge badge-neutral";
      verdictPill.textContent = "LOCKED";
      verdictDesc.textContent = "Authenticate with your Admin Bearer Token to unlock live telemetry.";
      setPostureRing(0, "arc-neutral");
    } else if (state.agents.length === 0 && state.reports.length === 0) {
      scoreNum.textContent = "—";
      verdictPill.className = "badge badge-info";
      verdictPill.textContent = "STANDBY";
      verdictDesc.textContent = "Awaiting initial mTLS check-in from starfort or sapper workers.";
      setPostureRing(22, "arc-neutral");
    } else {
      const score = Math.max(5, 100 - exposures * 35 - drifts * 12);
      scoreNum.textContent = String(score);
      if (exposures > 0) {
        verdictPill.className = "badge badge-danger";
        verdictPill.textContent = "EXPOSED";
        verdictDesc.textContent =
          exposures + " unintended port" + (exposures === 1 ? " is" : "s are") + " externally reachable right now.";
        setPostureRing(score, "arc-danger");
      } else if (drifts > 0) {
        verdictPill.className = "badge badge-warn";
        verdictPill.textContent = "DRIFT DETECTED";
        verdictDesc.textContent =
          "Zero unexpected ports exposed · " + drifts + " open TLS or HTTP security header drift finding(s).";
        setPostureRing(score, "arc-warn");
      } else {
        verdictPill.className = "badge badge-ok";
        verdictPill.textContent = "VERIFIED";
        verdictDesc.textContent = "External perimeter matches declared intended_public host policies.";
        setPostureRing(100, "arc-ok");
      }
    }

    // 4 Focused KPI Tiles
    $("kpi-agents").textContent = String(state.agents.length);
    $("kpi-agents-sub").textContent =
      starfortCount + " starfort · " + sapperCount + " sapper · " + totalSockets + " sockets";

    $("kpi-exposures").textContent = String(exposures);
    $("kpi-exposures-sub").textContent =
      resolvedFindings.length > 0 ? resolvedFindings.length + " verified resolved" : "Reachable & not intended_public";
    $("kpi-tile-exposures").classList.toggle("kpi-tile-alert", exposures > 0);

    $("kpi-drifts").textContent = String(drifts);
    $("kpi-drifts-sub").textContent = state.reports.length + " perimeter report(s) correlated";
    $("kpi-tile-drifts").classList.toggle("kpi-tile-warn", drifts > 0);

    $("kpi-tasks").textContent = String(state.tasks.length);
    $("kpi-tasks-sub").textContent =
      verifyJobs + " auto-verification job(s) · " + totalPackages + " pkgs";

    // Overview Panel 1: Action Required Priority Findings List
    const findingsRoot = $("overview-findings-list");
    if (!state.authenticated) {
      findingsRoot.innerHTML =
        '<div class="empty-state"><strong>Console Locked</strong>Authenticate to view prioritized security findings.</div>';
    } else if (openFindings.length === 0) {
      findingsRoot.innerHTML =
        '<div class="empty-state"><strong>No Open Security Findings</strong>' +
        (state.reports.length > 0
          ? "All audited perimeter endpoints conform to exposure and TLS/header policy."
          : "Enqueue a perimeter audit or connect agents to begin inside-out correlation.") +
        "</div>";
    } else {
      findingsRoot.innerHTML = openFindings
        .slice(0, 6)
        .map(function (f) {
          const cmd = buildSignCommandForFinding(f);
          let actionsHTML = "";
          if (cmd) {
            actionsHTML =
              '<button type="button" class="btn btn-subtle btn-xs copy-cmd-btn" data-cmd="' +
              esc(cmd) +
              '">Copy Sign Cmd</button>' +
              '<button type="button" class="btn btn-primary btn-xs load-builder-btn" ' +
              'data-agent="' +
              esc(f.agent_id) +
              '" data-category="' +
              esc(f.category) +
              '" data-port="' +
              esc(f.port) +
              '">Remediate</button>';
          } else {
            actionsHTML =
              '<button type="button" class="btn btn-subtle btn-xs open-policy-for-target-btn" data-target="' +
              esc(f.target_host) +
              '" data-port="' +
              esc(f.port) +
              '">Map Policy</button>';
          }

          return (
            '<div class="priority-item">' +
            '<div class="priority-item-main">' +
            '<div class="priority-item-top">' +
            severityBadge(f.severity) +
            '<span class="priority-target">' +
            esc(f.target_host) +
            ":" +
            esc(f.port) +
            "</span>" +
            '<span class="badge badge-neutral">' +
            esc(f.category) +
            "</span>" +
            (f.agent_id ? '<span class="muted mono">' + esc(f.agent_id) + "</span>" : "") +
            "</div>" +
            '<p class="priority-desc">' +
            esc(f.description || f.title || "") +
            "</p>" +
            "</div>" +
            '<div class="priority-actions">' +
            actionsHTML +
            "</div>" +
            "</div>"
          );
        })
        .join("");
    }

    // Overview Panel 2: Live mTLS Fleet Pulse Table
    const fleetTbody = $("overview-fleet-tbody");
    if (state.agents.length === 0) {
      fleetTbody.innerHTML =
        '<tr><td colspan="4" class="empty-cell">' +
        (state.authenticated ? "No mTLS agents have checked in yet." : "Authenticate to inspect connected mTLS agents.") +
        "</td></tr>";
    } else {
      fleetTbody.innerHTML = state.agents
        .map(function (a) {
          const isStarfort = a.role === "role:starfort";
          const roleBadge = isStarfort
            ? '<span class="badge badge-info">starfort</span>'
            : '<span class="badge badge-warn">sapper</span>';
          const lastTs = new Date(a.last_seen_at || 0).getTime();
          const ageSec = Number.isNaN(lastTs) ? 9999 : Math.floor((Date.now() - lastTs) / 1000);
          const dotClass = ageSec <= 45 ? "dot-ok" : "dot-neutral";
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(a.agent_id) +
            "</strong></td>" +
            "<td>" +
            roleBadge +
            "</td>" +
            '<td class="mono">' +
            esc(a.hostname || "—") +
            (a.version ? ' <span class="muted">v' + esc(a.version) + "</span>" : "") +
            "</td>" +
            "<td>" +
            '<span class="status-indicator">' +
            '<span class="status-dot ' +
            dotClass +
            '"></span>' +
            '<span class="mono">' +
            esc(fmtRelativeAge(a.last_seen_at)) +
            "</span>" +
            "</span>" +
            "</td>" +
            "</tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
     VIEW 1: Topology & Diff Matrix
     ========================================================================= */
  function matchReportsForHost(inv, policy) {
    const targets = new Set();
    if (policy && Array.isArray(policy.external_targets)) {
      policy.external_targets.forEach(function (t) {
        targets.add(String(t).toLowerCase());
      });
    }
    if (inv && inv.hostname) {
      targets.add(String(inv.hostname).toLowerCase());
    }
    if (inv && Array.isArray(inv.listening_sockets)) {
      inv.listening_sockets.forEach(function (s) {
        if (s.local_address && !isLoopbackAddr(s.local_address) && s.local_address !== "0.0.0.0" && s.local_address !== "::") {
          targets.add(String(s.local_address).toLowerCase());
        }
      });
    }
    return state.reports.filter(function (r) {
      return targets.has(String(r.target_host || "").toLowerCase());
    });
  }

  function classifyPortVerdict(entry, isIntended) {
    const allLoopback =
      entry.internal.length > 0 &&
      entry.internal.every(function (s) {
        return isLoopbackAddr(s.local_address);
      });
    if (entry.external && entry.external.reachable && !isIntended) {
      return {
        kind: "exposure",
        html: '<span class="verdict-indicator verdict-exposure"><span class="status-dot dot-danger"></span>Unexpected Exposure</span>',
      };
    }
    if (entry.external && entry.external.reachable && isIntended) {
      return {
        kind: "public",
        html: '<span class="verdict-indicator verdict-public"><span class="status-dot dot-ok"></span>Intended Public</span>',
      };
    }
    if (allLoopback) {
      return {
        kind: "loopback",
        html: '<span class="verdict-indicator verdict-loopback"><span class="status-dot dot-neutral"></span>Loopback Only</span>',
      };
    }
    if (entry.external && !entry.external.reachable) {
      return {
        kind: "filtered",
        html: '<span class="verdict-indicator verdict-filtered"><span class="status-dot dot-ok"></span>Firewall Filtered</span>',
      };
    }
    return {
      kind: "unverified",
      html: '<span class="verdict-indicator verdict-pending"><span class="status-dot dot-neutral"></span>Pending Probe</span>',
    };
  }

  function renderTopologyView() {
    const root = $("topology-matrix-root");
    const q = (state.queries.topology || "").toLowerCase();
    const polByAgent = {};
    state.policies.forEach(function (p) {
      polByAgent[p.agent_id] = p;
    });

    const cardsHTML = [];
    const matchedReportTargets = new Set();

    state.inventories.forEach(function (inv) {
      const pol = polByAgent[inv.agent_id] || null;
      const intendedPorts = (pol && pol.intended_public_ports) || [];
      const intendedSet = new Set(intendedPorts);
      const matchedReports = matchReportsForHost(inv, pol);
      matchedReports.forEach(function (r) {
        matchedReportTargets.add(String(r.target_host).toLowerCase());
      });

      const extTargetsList = pol && pol.external_targets && pol.external_targets.length ? pol.external_targets : [];
      const extTargetsStr = extTargetsList.length ? extTargetsList.join(", ") : inv.hostname;
      const hostHaystack = [inv.agent_id, inv.hostname, extTargetsStr].join(" ").toLowerCase();
      const hostMatchesQuery = !q || hostHaystack.indexOf(q) !== -1;

      const portMap = new Map();
      (inv.listening_sockets || []).forEach(function (sock) {
        if (sock.local_address === "127.0.0.11") {
          return;
        }
        const key = sock.port;
        if (!portMap.has(key)) {
          portMap.set(key, { port: key, internal: [], external: null });
        }
        portMap.get(key).internal.push(sock);
      });

      matchedReports.forEach(function (rep) {
        (rep.port_results || []).forEach(function (pr) {
          if (!portMap.has(pr.port)) {
            portMap.set(pr.port, { port: pr.port, internal: [], external: null });
          }
          portMap.get(pr.port).external = {
            targetHost: rep.target_host,
            reachable: pr.reachable,
            latencyMs: pr.latency_ms,
          };
        });
      });

      const sortedPorts = Array.from(portMap.keys()).sort(function (a, b) {
        return a - b;
      });

      let rowsHTML = "";
      let visibleCount = 0;

      sortedPorts.forEach(function (port) {
        const entry = portMap.get(port);
        const isIntended = intendedSet.has(port);
        const verdict = classifyPortVerdict(entry, isIntended);

        if (state.portFilter !== "all" && verdict.kind !== state.portFilter) {
          return;
        }

        if (q && !hostMatchesQuery) {
          const rowHaystack =
            String(port) +
            " " +
            entry.internal
              .map(function (s) {
                return [s.protocol, s.local_address, s.process_name].join(" ");
              })
              .join(" ") +
            " " +
            (entry.external ? entry.external.targetHost : "");
          if (rowHaystack.toLowerCase().indexOf(q) === -1) {
            return;
          }
        }
        visibleCount++;

        const internalHTML = entry.internal.length
          ? '<div class="socket-list">' +
            entry.internal
              .map(function (s) {
                const proc = s.process_name
                  ? '<span class="socket-item-proc">· ' + esc(s.process_name) + (s.pid ? "#" + esc(s.pid) : "") + "</span>"
                  : "";
                return (
                  '<span class="socket-item">' +
                  esc(s.protocol) +
                  " " +
                  esc(s.local_address) +
                  ":" +
                  esc(s.port) +
                  " " +
                  proc +
                  "</span>"
                );
              })
              .join("") +
            "</div>"
          : '<span class="muted">No internal socket</span>';

        let extCell = '<span class="muted">Unprobed</span>';
        if (entry.external) {
          if (entry.external.reachable) {
            extCell =
              '<span class="badge ' +
              (isIntended ? "badge-ok" : "badge-danger") +
              '">Reachable · ' +
              esc(entry.external.latencyMs || 0) +
              ' ms</span> <span class="muted mono">' +
              esc(entry.external.targetHost) +
              "</span>";
          } else {
            extCell =
              '<span class="badge badge-neutral">Closed / Filtered</span> <span class="muted mono">' +
              esc(entry.external.targetHost) +
              "</span>";
          }
        }

        let quickActions = "";
        if (verdict.kind === "exposure" && SAFE_IDENT_RE.test(inv.agent_id)) {
          const signCmd =
            "vauban-ctl sign -key admin_ed25519.key -agent " +
            inv.agent_id +
            " -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port " +
            port +
            " -submit";
          quickActions =
            '<button type="button" class="btn btn-danger btn-xs copy-cmd-btn" data-cmd="' +
            esc(signCmd) +
            '">Copy Block Cmd</button> ' +
            '<button type="button" class="btn btn-subtle btn-xs load-builder-btn" data-agent="' +
            esc(inv.agent_id) +
            '" data-category="UNEXPECTED_EXPOSURE" data-port="' +
            esc(port) +
            '">Builder</button>';
        }

        rowsHTML +=
          '<tr class="' +
          (verdict.kind === "exposure" ? "row-exposure" : "") +
          '">' +
          '<td class="mono"><strong>' +
          esc(port) +
          "</strong></td>" +
          "<td>" +
          internalHTML +
          "</td>" +
          "<td>" +
          (isIntended
            ? '<span class="badge badge-ok">intended_public</span>'
            : '<span class="badge badge-neutral">internal_only</span>') +
          "</td>" +
          "<td>" +
          extCell +
          "</td>" +
          "<td>" +
          verdict.html +
          "</td>" +
          '<td class="col-right">' +
          quickActions +
          "</td>" +
          "</tr>";
      });

      if (q && !hostMatchesQuery && visibleCount === 0) {
        return;
      }

      if (visibleCount === 0) {
        rowsHTML = '<tr><td colspan="6" class="empty-cell">No ports match the active filter on this host.</td></tr>';
      }

      const osDesc = inv.os
        ? [inv.os.distribution || inv.os.family, inv.os.version, inv.os.architecture].filter(Boolean).join(" ")
        : "";
      const nonLoopbackPorts = sortedPorts.filter(function (p) {
        const e = portMap.get(p);
        return !(
          e.internal.length > 0 &&
          e.internal.every(function (s) {
            return isLoopbackAddr(s.local_address);
          })
        );
      });

      cardsHTML.push(
        '<article class="surface host-card">' +
          '<div class="host-card-head">' +
          '<div class="host-identity">' +
          '<span class="badge badge-info">starfort</span>' +
          "<h3>" +
          esc(inv.agent_id) +
          "</h3>" +
          '<span class="host-meta-sep">&middot;</span>' +
          '<span class="host-meta-item mono">' +
          esc(inv.hostname) +
          "</span>" +
          (osDesc ? '<span class="host-meta-sep">&middot;</span><span class="host-meta-item">' + esc(osDesc) + "</span>" : "") +
          "</div>" +
          '<div class="host-controls">' +
          '<span class="host-meta-item">Target: <code>' +
          esc(extTargetsStr) +
          "</code></span>" +
          '<button type="button" class="btn btn-subtle btn-xs edit-host-policy-btn" ' +
          'data-agent="' +
          esc(inv.agent_id) +
          '" data-targets="' +
          esc(extTargetsList.join(",")) +
          '" data-ports="' +
          esc(intendedPorts.join(",")) +
          '">Edit Policy</button>' +
          (extTargetsList.length > 0
            ? '<button type="button" class="btn btn-primary btn-xs quick-audit-host-btn" ' +
              'data-target="' +
              esc(extTargetsList[0]) +
              '" data-ports="' +
              esc((nonLoopbackPorts.length ? nonLoopbackPorts : [80, 443]).join(",")) +
              '">Re-Audit</button>'
            : "") +
          "</div>" +
          "</div>" +
          '<div class="table-container"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Internal Socket (starfort)</th><th>Policy</th><th>External Probe (sapper)</th><th>Verdict</th><th class=\"col-right\">Action</th></tr></thead>" +
          "<tbody>" +
          rowsHTML +
          "</tbody></table></div></article>"
      );
    });

    // Unmapped external sapper reports
    state.reports.forEach(function (rep) {
      if (matchedReportTargets.has(String(rep.target_host).toLowerCase())) {
        return;
      }
      if (q && String(rep.target_host || "").toLowerCase().indexOf(q) === -1 && String(rep.agent_id || "").toLowerCase().indexOf(q) === -1) {
        return;
      }
      let rows = "";
      (rep.port_results || []).forEach(function (pr) {
        const kind = pr.reachable ? "exposure" : "filtered";
        if (state.portFilter !== "all" && state.portFilter !== kind) {
          return;
        }
        rows +=
          "<tr>" +
          '<td class="mono"><strong>' +
          esc(pr.port) +
          "</strong></td>" +
          '<td><span class="muted">No starfort inventory mapped</span></td>' +
          '<td><span class="badge badge-neutral">unmapped</span></td>' +
          "<td>" +
          (pr.reachable
            ? '<span class="badge badge-warn">Reachable · ' + esc(pr.latency_ms || 0) + " ms</span>"
            : '<span class="badge badge-neutral">Closed / Filtered</span>') +
          "</td>" +
          "<td>" +
          (pr.reachable
            ? '<span class="verdict-indicator verdict-exposure"><span class="status-dot dot-warn"></span>External Only</span>'
            : '<span class="verdict-indicator verdict-public"><span class="status-dot dot-ok"></span>Closed</span>') +
          "</td>" +
          '<td class="col-right">' +
          '<button type="button" class="btn btn-subtle btn-xs open-policy-for-target-btn" data-target="' +
          esc(rep.target_host) +
          '" data-port="' +
          esc(pr.port) +
          '">Map Host</button>' +
          "</td></tr>";
      });

      const auditedPorts = (rep.port_results || [])
        .map(function (pr) {
          return pr.port;
        })
        .join(",");

      cardsHTML.push(
        '<article class="surface host-card">' +
          '<div class="host-card-head">' +
          '<div class="host-identity">' +
          '<span class="badge badge-warn">sapper target</span>' +
          "<h3>" +
          esc(rep.target_host) +
          "</h3>" +
          '<span class="host-meta-sep">&middot;</span>' +
          '<span class="host-meta-item">Audited by <code>' +
          esc(rep.agent_id) +
          "</code></span>" +
          "</div>" +
          '<div class="host-controls">' +
          '<button type="button" class="btn btn-subtle btn-xs open-policy-for-target-btn" data-target="' +
          esc(rep.target_host) +
          '" data-port="">Map Policy</button>' +
          '<button type="button" class="btn btn-primary btn-xs quick-audit-host-btn" data-target="' +
          esc(rep.target_host) +
          '" data-ports="' +
          esc(auditedPorts || "80,443") +
          '">Re-Audit</button>' +
          "</div>" +
          "</div>" +
          '<div class="table-container"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Internal Socket</th><th>Policy</th><th>External Probe (sapper)</th><th>Verdict</th><th class=\"col-right\">Action</th></tr></thead>" +
          "<tbody>" +
          (rows || '<tr><td colspan="6" class="empty-cell">No port probes match filter.</td></tr>') +
          "</tbody></table></div></article>"
      );
    });

    root.innerHTML =
      cardsHTML.length > 0
        ? cardsHTML.join("")
        : '<div class="surface empty-state"><strong>' +
          (state.authenticated ? "No Matching Host Topologies" : "Console Locked") +
          "</strong>" +
          (state.authenticated
            ? "Waiting for starfort socket inventories or sapper perimeter reports."
            : "Authenticate with your Admin Bearer Token to inspect per-host port diffs.") +
          "</div>";
  }

  /* =========================================================================
     VIEW 2: TLS & Header Posture
     ========================================================================= */
  function headerMatrixIcon(hc, headerName, optional) {
    const checkSVG =
      '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 8.5L6.5 11.5L12.5 4.5" /></svg>';
    const crossSVG =
      '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" /></svg>';
    const minusSVG =
      '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4.5 8h7" /></svg>';

    if (hc && hc.present) {
      const tip = headerName + ": " + (hc.value || "present");
      return '<span class="hdr-icon hdr-present" title="' + esc(tip) + '" aria-label="' + esc(tip) + '">' + checkSVG + "</span>";
    }
    if (optional) {
      const tipOpt = headerName + ": not set (optional)";
      return '<span class="hdr-icon hdr-optional" title="' + esc(tipOpt) + '" aria-label="' + esc(tipOpt) + '">' + minusSVG + "</span>";
    }
    const tipMiss = headerName + ": MISSING";
    return '<span class="hdr-icon hdr-missing" title="' + esc(tipMiss) + '" aria-label="' + esc(tipMiss) + '">' + crossSVG + "</span>";
  }

  function renderPostureView() {
    const q = (state.queries.posture || "").toLowerCase();
    const tlsRows = [];
    const hdrRows = [];
    let tlsTotal = 0;
    let certIssues = 0;
    let hdrIssues = 0;
    let bannerLeaks = 0;

    state.reports.forEach(function (rep) {
      const guardBadge = rep.ownership_verified
        ? '<span class="badge badge-ok" title="Verified _vauban-verify DNS TXT record">DNS TXT</span>'
        : '<span class="badge badge-neutral" title="Matched explicit sapper CIDR/IP allowlist">Allowed IP</span>';

      (rep.tls_findings || []).forEach(function (tf) {
        tlsTotal++;
        const strongProto = tf.protocol_version === "TLS 1.3" || tf.protocol_version === "TLS 1.2";
        const expDate = tf.expires_at ? new Date(tf.expires_at) : null;
        const days =
          typeof tf.days_until_expiry === "number" && tf.days_until_expiry !== 0
            ? tf.days_until_expiry
            : expDate
            ? Math.floor((expDate.getTime() - Date.now()) / 86400000)
            : 0;

        if (!tf.verified_chain || tf.expired || days <= 14 || !strongProto) {
          certIssues++;
        }

        const endpointStr = rep.target_host + ":" + tf.port;
        const sansStr = (tf.sans || []).join(", ");
        if (q) {
          const hay = [endpointStr, tf.protocol_version, tf.cipher_suite, tf.subject, sansStr, tf.issuer].join(" ").toLowerCase();
          if (hay.indexOf(q) === -1) {
            return;
          }
        }

        const protoBadge =
          '<span class="badge ' +
          (tf.protocol_version === "TLS 1.3" ? "badge-ok" : strongProto ? "badge-info" : "badge-danger") +
          '">' +
          esc(tf.protocol_version) +
          "</span>";

        const chainBadge = tf.verified_chain
          ? '<span class="badge badge-ok">Trusted</span>'
          : '<span class="badge badge-danger">Untrusted</span>';

        const barVal = Math.max(0, Math.min(90, days));
        let barClass = "exp-ok";
        let expText = days + "d remaining";
        let expTextClass = "text-ok";
        if (tf.expired || days <= 0) {
          barClass = "exp-danger";
          expText = "EXPIRED (" + days + "d)";
          expTextClass = "text-danger";
        } else if (days <= 14) {
          barClass = "exp-danger";
          expText = days + "d left (<=14d)";
          expTextClass = "text-danger";
        } else if (days <= 30) {
          barClass = "exp-warn";
          expText = days + "d remaining";
          expTextClass = "text-warn";
        }

        tlsRows.push(
          "<tr>" +
            '<td class="mono"><strong>' +
            esc(endpointStr) +
            "</strong></td>" +
            "<td>" +
            guardBadge +
            "</td>" +
            "<td>" +
            protoBadge +
            (tf.cipher_suite ? '<div class="muted mono">' + esc(tf.cipher_suite) + "</div>" : "") +
            "</td>" +
            '<td class="mono">' +
            esc(tf.subject || "—") +
            (sansStr ? '<div class="muted">SANs: ' + esc(sansStr) + "</div>" : "") +
            "</td>" +
            '<td class="mono">' +
            esc(tf.issuer || "—") +
            "</td>" +
            "<td>" +
            chainBadge +
            "</td>" +
            "<td>" +
            '<div class="exp-cell">' +
            '<span class="mono ' +
            expTextClass +
            '">' +
            esc(expText) +
            "</span>" +
            '<progress class="exp-progress ' +
            barClass +
            '" max="90" value="' +
            esc(barVal) +
            '"></progress>' +
            "</div>" +
            "</td></tr>"
        );
      });

      (rep.http_findings || []).forEach(function (hf) {
        const missingCore =
          !(hf.hsts && hf.hsts.present) ||
          !(hf.csp && hf.csp.present) ||
          !(hf.x_frame_options && hf.x_frame_options.present) ||
          !(hf.x_content_type_options && hf.x_content_type_options.present);
        if (missingCore) {
          hdrIssues++;
        }
        if (hf.server_banner_exposed) {
          bannerLeaks++;
        }

        const endpointStr = rep.target_host + ":" + hf.port;
        if (q) {
          const hay = [endpointStr, hf.status_code, hf.server_banner].join(" ").toLowerCase();
          if (hay.indexOf(q) === -1) {
            return;
          }
        }

        const bannerHTML = hf.server_banner_exposed
          ? '<span class="badge badge-warn" title="Server version banner exposed">' + esc(hf.server_banner) + "</span>"
          : '<span class="badge badge-ok">Redacted</span>';

        hdrRows.push(
          "<tr>" +
            '<td class="mono"><strong>' +
            esc(endpointStr) +
            "</strong></td>" +
            '<td><span class="badge badge-info">' +
            esc(hf.status_code) +
            "</span></td>" +
            '<td class="col-center">' +
            headerMatrixIcon(hf.hsts, "Strict-Transport-Security", false) +
            "</td>" +
            '<td class="col-center">' +
            headerMatrixIcon(hf.csp, "Content-Security-Policy", false) +
            "</td>" +
            '<td class="col-center">' +
            headerMatrixIcon(hf.x_frame_options, "X-Frame-Options", false) +
            "</td>" +
            '<td class="col-center">' +
            headerMatrixIcon(hf.x_content_type_options, "X-Content-Type-Options", false) +
            "</td>" +
            '<td class="col-center">' +
            headerMatrixIcon(hf.referrer_policy, "Referrer-Policy", true) +
            "</td>" +
            "<td>" +
            bannerHTML +
            "</td></tr>"
        );
      });
    });

    $("posture-stat-tls").textContent = String(tlsTotal);
    $("posture-stat-cert-issues").textContent = String(certIssues);
    $("posture-stat-hdr-issues").textContent = String(hdrIssues);
    $("posture-stat-banners").textContent = String(bannerLeaks);

    $("tls-tbody").innerHTML =
      tlsRows.length > 0
        ? tlsRows.join("")
        : '<tr><td colspan="7" class="empty-cell">No TLS endpoint telemetry recorded' + (q ? " matching filter." : " yet.") + "</td></tr>";

    $("headers-tbody").innerHTML =
      hdrRows.length > 0
        ? hdrRows.join("")
        : '<tr><td colspan="8" class="empty-cell">No HTTP security header telemetry recorded' + (q ? " matching filter." : " yet.") + "</td></tr>";

    // Perimeter Audit Job Queue Table
    const filteredJobs = state.jobs.filter(function (rec) {
      if (!q) {
        return true;
      }
      const jb = rec.job || {};
      const hay = [jb.job_id, jb.target_host, rec.status, rec.leased_by, rec.triggered_by_task_id].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });

    const jobsTbody = $("jobs-tbody");
    if (filteredJobs.length === 0) {
      jobsTbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No perimeter audit jobs' + (q ? " match filter." : " queued yet.") + "</td></tr>";
    } else {
      jobsTbody.innerHTML = filteredJobs
        .map(function (rec) {
          const jb = rec.job || {};
          const stClass =
            rec.status === "completed" ? "badge-ok" : rec.status === "leased" ? "badge-info" : "badge-warn";
          const checks = ["TCP", jb.check_tls ? "TLS" : null, jb.check_http_headers ? "HTTP" : null]
            .filter(Boolean)
            .join(" · ");
          const triggerBadge = rec.triggered_by_task_id
            ? '<span class="badge badge-accent">Auto Verify (' + esc(rec.triggered_by_task_id) + ")</span>"
            : '<span class="badge badge-neutral">Operator</span>';
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(jb.job_id) +
            "</strong></td>" +
            '<td class="mono">' +
            esc(jb.target_host) +
            "</td>" +
            '<td class="mono">' +
            esc((jb.ports || []).join(", ")) +
            "</td>" +
            '<td><span class="badge badge-neutral">' +
            esc(checks) +
            "</span></td>" +
            '<td><span class="badge ' +
            stClass +
            '">' +
            esc(rec.status) +
            "</span></td>" +
            '<td class="mono">' +
            esc(rec.leased_by || "—") +
            "</td>" +
            "<td>" +
            triggerBadge +
            "</td></tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
     VIEW 3: Remediation Queue, Interactive Command Builder & Audit Trail
     ========================================================================= */
  function formatActionParamsSummary(action, params) {
    const p = params || {};
    if (action === "ACTION_APPLY_FIREWALL_RULE" && p.apply_firewall_rule) {
      const fw = p.apply_firewall_rule;
      return (
        String(fw.decision || "deny") +
        " " +
        String(fw.direction || "inbound") +
        " " +
        String(fw.protocol || "tcp") +
        " " +
        String(fw.source_cidr || "") +
        " -> :" +
        String(fw.port || "")
      );
    }
    if (action === "ACTION_RELOAD_SERVICE" && p.reload_service) {
      return "unit " + String(p.reload_service.unit_name || "");
    }
    if (action === "ACTION_UPDATE_PACKAGE" && p.update_package) {
      return String(p.update_package.package_name || "") + " -> " + String(p.update_package.target_version || "");
    }
    return JSON.stringify(p);
  }

  function renderRemediationView() {
    const q = (state.queries.remediation || "").toLowerCase();

    const filteredFindings = state.findings
      .filter(function (f) {
        if (state.findingFilter !== "all" && f.status !== state.findingFilter) {
          return false;
        }
        if (!q) {
          return true;
        }
        const hay = [f.severity, f.category, f.rule, f.target_host, f.port, f.agent_id, f.hostname, f.description]
          .join(" ")
          .toLowerCase();
        return hay.indexOf(q) !== -1;
      })
      .sort(function (a, b) {
        if (a.status !== b.status) {
          return a.status === "open" ? -1 : 1;
        }
        const ra = SEVERITY_RANK[a.severity] !== undefined ? SEVERITY_RANK[a.severity] : 9;
        const rb = SEVERITY_RANK[b.severity] !== undefined ? SEVERITY_RANK[b.severity] : 9;
        return ra - rb;
      });

    const findingsTbody = $("findings-tbody");
    if (filteredFindings.length === 0) {
      findingsTbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">No ' +
        esc(state.findingFilter === "all" ? "" : state.findingFilter + " ") +
        "correlated findings" +
        (q ? " match search." : " recorded.") +
        "</td></tr>";
    } else {
      findingsTbody.innerHTML = filteredFindings
        .map(function (f) {
          const stClass = f.status === "open" ? "badge-danger" : "badge-ok";
          const cmd = buildSignCommandForFinding(f);
          let actionHTML = '<span class="badge badge-ok">Verified Resolved</span>';

          if (f.status === "open") {
            if (cmd) {
              actionHTML =
                '<button type="button" class="btn btn-subtle btn-xs copy-cmd-btn" data-cmd="' +
                esc(cmd) +
                '">Copy Cmd</button> ' +
                '<button type="button" class="btn btn-primary btn-xs load-builder-btn" ' +
                'data-agent="' +
                esc(f.agent_id) +
                '" data-category="' +
                esc(f.category) +
                '" data-port="' +
                esc(f.port) +
                '">Builder</button>';
            } else {
              actionHTML =
                '<button type="button" class="btn btn-subtle btn-xs open-policy-for-target-btn" data-target="' +
                esc(f.target_host) +
                '" data-port="' +
                esc(f.port) +
                '">Map Policy</button>';
            }
          }

          return (
            '<tr class="' +
            (f.status === "open" && f.category === "UNEXPECTED_EXPOSURE" ? "row-exposure" : "") +
            '">' +
            "<td>" +
            severityBadge(f.severity) +
            "</td>" +
            '<td><span class="badge ' +
            stClass +
            '">' +
            esc(f.status) +
            "</span></td>" +
            '<td class="mono"><strong>' +
            esc(f.category) +
            '</strong><div class="muted">' +
            esc(f.rule || "") +
            "</div></td>" +
            '<td class="mono"><strong>' +
            esc(f.target_host) +
            ":" +
            esc(f.port) +
            '</strong><div class="muted">' +
            esc(f.agent_id ? f.agent_id + (f.hostname ? " · " + f.hostname : "") : "unmapped host") +
            "</div></td>" +
            "<td>" +
            esc(f.description) +
            "</td>" +
            '<td class="col-right">' +
            actionHTML +
            "</td></tr>"
          );
        })
        .join("");
    }

    // Signed Remediation Tasks & Auto Verification Audit Trail
    const jobsByTask = {};
    state.jobs.forEach(function (j) {
      if (j.triggered_by_task_id) {
        jobsByTask[j.triggered_by_task_id] = j;
      }
    });

    const filteredTasks = state.tasks.filter(function (rec) {
      if (!q) {
        return true;
      }
      const tk = rec.task || {};
      const hay = [tk.task_id, tk.target_agent_id, tk.action, JSON.stringify(tk.parameters || {}), rec.status, rec.result_detail]
        .join(" ")
        .toLowerCase();
      return hay.indexOf(q) !== -1;
    });

    const tasksTbody = $("tasks-tbody");
    if (filteredTasks.length === 0) {
      tasksTbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No signed remediation tasks' +
        (q ? " match search." : " submitted yet.") +
        "</td></tr>";
    } else {
      tasksTbody.innerHTML = filteredTasks
        .map(function (rec) {
          const tk = rec.task || {};
          const sigShort = tk.signature ? tk.signature.slice(0, 14) + "…" : "—";
          const rawParams = JSON.stringify(tk.parameters || {});
          const cleanParams = formatActionParamsSummary(tk.action, tk.parameters);

          let stClass = "badge-info";
          if (rec.status === "succeeded") {
            stClass = "badge-ok";
          } else if (rec.status === "failed") {
            stClass = "badge-danger";
          } else if (rec.status === "queued") {
            stClass = "badge-warn";
          }

          const linkedJob = jobsByTask[tk.task_id];
          let recheckHTML = '<span class="muted">—</span>';
          if (linkedJob && linkedJob.job) {
            const jClass = linkedJob.status === "completed" ? "badge-ok" : "badge-info";
            recheckHTML =
              '<span class="badge ' +
              jClass +
              '">' +
              esc(linkedJob.job.job_id) +
              " · " +
              esc(linkedJob.status) +
              "</span>";
          }

          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(tk.task_id) +
            "</strong></td>" +
            '<td class="mono">' +
            esc(tk.target_agent_id) +
            "</td>" +
            '<td><span class="badge badge-accent">' +
            esc(tk.action) +
            "</span></td>" +
            '<td class="mono" title="' +
            esc(rawParams) +
            '">' +
            esc(cleanParams) +
            "</td>" +
            '<td class="mono" title="Nonce: ' +
            esc(tk.nonce || "") +
            " · Signature: " +
            esc(tk.signature || "") +
            '">' +
            esc(sigShort) +
            "</td>" +
            '<td><span class="badge ' +
            stClass +
            '">' +
            esc(rec.status) +
            "</span>" +
            (rec.result_detail ? '<div class="muted">' + esc(rec.result_detail) + "</div>" : "") +
            "</td>" +
            "<td>" +
            recheckHTML +
            "</td></tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
     Interactive Offline vauban-ctl sign Command Builder (Invariant 3 Safe)
     ========================================================================= */
  function renderCommandBuilder() {
    const action = $("bld-action").value;
    $("bld-params-fw").classList.toggle("hidden", action !== "ACTION_APPLY_FIREWALL_RULE");
    $("bld-params-svc").classList.toggle("hidden", action !== "ACTION_RELOAD_SERVICE");
    $("bld-params-pkg").classList.toggle("hidden", action !== "ACTION_UPDATE_PACKAGE");

    const agent = ($("bld-agent").value || "").trim();
    const keyPath = ($("bld-key-path").value || "").trim();
    const ttl = $("bld-ttl").value || "15m";
    const delivery = $("bld-delivery").value || "submit";

    const errors = [];

    if (!SAFE_IDENT_RE.test(agent) || hasShellMeta(agent)) {
      errors.push("Agent ID must match [a-zA-Z0-9][a-zA-Z0-9._-]{1,127} with zero shell metacharacters.");
    }
    if (!SAFE_KEYPATH_RE.test(keyPath) || hasShellMeta(keyPath) || keyPath.indexOf("BEGIN") !== -1) {
      errors.push("Key file must be a clean filename/path on your workstation (never paste key material).");
    }

    const args = ["vauban-ctl", "sign", "-key", keyPath, "-agent", agent, "-action", action];

    if (action === "ACTION_APPLY_FIREWALL_RULE") {
      const dir = $("bld-fw-dir").value;
      const dec = $("bld-fw-dec").value;
      const proto = $("bld-fw-proto").value;
      const cidr = ($("bld-fw-cidr").value || "").trim();
      const portRaw = ($("bld-fw-port").value || "").trim();
      const portNum = /^\d+$/.test(portRaw) ? parseInt(portRaw, 10) : 0;

      if (dir !== "inbound" && dir !== "outbound") {
        errors.push("Invalid firewall direction.");
      }
      if (dec !== "deny" && dec !== "allow") {
        errors.push("Invalid firewall decision.");
      }
      if (proto !== "tcp" && proto !== "udp") {
        errors.push("Invalid transport protocol.");
      }
      if (!isValidCIDR(cidr)) {
        errors.push("Source CIDR must be a canonical IPv4 or IPv6 network prefix (e.g. 0.0.0.0/0).");
      }
      if (portNum < 1 || portNum > 65535) {
        errors.push("Port must be an integer between 1 and 65535.");
      }
      args.push("-direction", dir, "-decision", dec, "-proto", proto, "-cidr", cidr, "-port", String(portNum));
    } else if (action === "ACTION_RELOAD_SERVICE") {
      const unit = ($("bld-svc-unit").value || "").trim();
      if (!SYSTEMD_UNIT_RE.test(unit) || hasShellMeta(unit)) {
        errors.push("Unit name must end in .service/.socket/.timer/.target/.mount/.path without shell characters.");
      }
      args.push("-unit", unit);
    } else if (action === "ACTION_UPDATE_PACKAGE") {
      const pkg = ($("bld-pkg-name").value || "").trim();
      const ver = ($("bld-pkg-ver").value || "").trim();
      if (!PKG_NAME_RE.test(pkg) || hasShellMeta(pkg)) {
        errors.push("Package name must start and end with alphanumeric characters.");
      }
      if (!PKG_VERSION_RE.test(ver) || hasShellMeta(ver)) {
        errors.push("Target version must start with a digit 0-9 and end with an alphanumeric character.");
      }
      args.push("-package", pkg, "-version", ver);
    }

    if (ttl && ttl !== "15m" && /^[0-9]+[mh]$/.test(ttl)) {
      args.push("-ttl", ttl);
    }

    if (delivery === "file") {
      args.push("-out", "signed-task.json");
    } else {
      args.push("-submit");
    }

    const validBadge = $("bld-valid-badge");
    const previewEl = $("bld-cmd-preview");
    const msgEl = $("bld-validation-msg");
    const copyBtn = $("bld-copy-btn");

    if (errors.length > 0) {
      state.builderCommand = "";
      validBadge.className = "badge badge-danger";
      validBadge.textContent = "Invalid Input";
      previewEl.textContent = "# Fix validation error to generate shell-safe command:\n# " + errors[0];
      msgEl.textContent = errors[0];
      copyBtn.disabled = true;
    } else {
      state.builderCommand = args.join(" ");
      validBadge.className = "badge badge-ok";
      validBadge.textContent = "Shell-Safe";
      previewEl.textContent = state.builderCommand;
      msgEl.textContent =
        delivery === "file"
          ? "Run offline on your signing workstation, then upload signed-task.json via 'Upload Signed JSON...'."
          : "Run on your signing workstation where your 0600 Ed25519 private key resides.";
      copyBtn.disabled = false;
    }
  }

  function loadFindingIntoBuilder(agentId, category, port) {
    switchTab("remediation");
    if (agentId && SAFE_IDENT_RE.test(agentId)) {
      $("bld-agent").value = agentId;
    }
    if (category === "UNEXPECTED_EXPOSURE") {
      $("bld-action").value = "ACTION_APPLY_FIREWALL_RULE";
      $("bld-fw-dir").value = "inbound";
      $("bld-fw-dec").value = "deny";
      $("bld-fw-proto").value = "tcp";
      $("bld-fw-cidr").value = "0.0.0.0/0";
      if (port && Number(port) >= 1 && Number(port) <= 65535) {
        $("bld-fw-port").value = String(port);
      }
    } else {
      $("bld-action").value = "ACTION_RELOAD_SERVICE";
      $("bld-svc-unit").value = "nginx.service";
    }
    renderCommandBuilder();
    const card = $("sign-builder-card");
    if (card && card.scrollIntoView) {
      card.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    showToast("Loaded remediation parameters into offline command builder.", "info");
  }

  /* =========================================================================
     VIEW 4: Host Deep Inventory (Segmented Tabs + Live Search)
     ========================================================================= */
  function switchInventorySubTab(subTab) {
    state.inventorySubTab = subTab;
    document.querySelectorAll("[data-inv-tab]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-inv-tab") === subTab);
    });
    $("inv-panel-sockets").classList.toggle("hidden", subTab !== "sockets");
    $("inv-panel-services").classList.toggle("hidden", subTab !== "services");
    $("inv-panel-packages").classList.toggle("hidden", subTab !== "packages");
  }

  function renderInventoryView() {
    const sel = $("inventory-host-select");
    const summaryEl = $("inventory-host-summary");
    const sockTbody = $("inv-sockets-tbody");
    const svcTbody = $("inv-services-tbody");
    const pkgTbody = $("inv-packages-tbody");

    if (state.inventories.length === 0) {
      sel.innerHTML = '<option value="">No starfort hosts reporting</option>';
      summaryEl.innerHTML =
        '<div class="surface stat-cell"><span class="stat-label">Status</span><strong class="stat-val">Awaiting Snapshot</strong></div>';
      $("inv-count-sockets").textContent = "0";
      $("inv-count-services").textContent = "0";
      $("inv-count-packages").textContent = "0";
      $("inv-packages-showing").textContent = "Showing 0 packages";
      sockTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No host inventory snapshots received yet.</td></tr>';
      svcTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No systemd units or containers reported yet.</td></tr>';
      pkgTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No installed OS package snapshots available.</td></tr>';
      return;
    }

    const exists = state.inventories.some(function (i) {
      return i.agent_id === state.selectedInventoryAgent;
    });
    if (!exists) {
      state.selectedInventoryAgent = state.inventories[0].agent_id;
    }

    sel.innerHTML = state.inventories
      .map(function (i) {
        const selected = i.agent_id === state.selectedInventoryAgent ? " selected" : "";
        return '<option value="' + esc(i.agent_id) + '"' + selected + ">" + esc(i.agent_id + " · " + i.hostname) + "</option>";
      })
      .join("");

    const inv =
      state.inventories.find(function (i) {
        return i.agent_id === state.selectedInventoryAgent;
      }) || state.inventories[0];

    const os = inv.os || {};
    const sockets = inv.listening_sockets || [];
    const units = inv.systemd_units || [];
    const containers = inv.containers || [];
    const packages = inv.packages || [];

    summaryEl.innerHTML =
      '<div class="surface stat-cell">' +
      '<span class="stat-label">Hostname &amp; Agent CN</span>' +
      '<strong class="stat-val">' +
      esc(inv.hostname) +
      "</strong>" +
      '<span class="stat-sub mono">' +
      esc(inv.agent_id) +
      "</span></div>" +
      '<div class="surface stat-cell">' +
      '<span class="stat-label">OS Distribution</span>' +
      '<strong class="stat-val">' +
      esc(((os.distribution || os.family || "linux") + " " + (os.version || "")).trim()) +
      "</strong>" +
      '<span class="stat-sub">Arch: ' +
      esc(os.architecture || "—") +
      "</span></div>" +
      '<div class="surface stat-cell">' +
      '<span class="stat-label">Kernel Release</span>' +
      '<strong class="stat-val">' +
      esc(os.kernel_version || "—") +
      "</strong>" +
      '<span class="stat-sub">Collected ' +
      esc(fmtRelativeAge(inv.collected_at)) +
      "</span></div>" +
      '<div class="surface stat-cell">' +
      '<span class="stat-label">Snapshot Footprint</span>' +
      '<strong class="stat-val tabular">' +
      esc(sockets.length) +
      " sockets</strong>" +
      '<span class="stat-sub">' +
      esc(units.length + containers.length) +
      " services · " +
      esc(packages.length) +
      " packages</span></div>";

    const q = (state.queries.inventory || "").toLowerCase();

    // 1. Listening Sockets
    const filteredSockets = sockets.filter(function (s) {
      if (!q) {
        return true;
      }
      return [s.protocol, s.local_address, s.port, s.process_name, s.pid].join(" ").toLowerCase().indexOf(q) !== -1;
    });

    $("inv-count-sockets").textContent = String(filteredSockets.length);
    sockTbody.innerHTML =
      filteredSockets.length === 0
        ? '<tr><td colspan="5" class="empty-cell">No listening sockets match filter.</td></tr>'
        : filteredSockets
            .map(function (s) {
              const loop = isLoopbackAddr(s.local_address);
              const wild = s.local_address === "0.0.0.0" || s.local_address === "::";
              const scopeBadge = loop
                ? '<span class="badge badge-neutral">Loopback</span>'
                : wild
                ? '<span class="badge badge-warn">Wildcard (All IFs)</span>'
                : '<span class="badge badge-info">Interface Bound</span>';
              return (
                "<tr>" +
                '<td><span class="badge badge-info">' +
                esc(s.protocol) +
                "</span></td>" +
                '<td class="mono">' +
                esc(s.local_address) +
                "</td>" +
                '<td class="mono"><strong>' +
                esc(s.port) +
                "</strong></td>" +
                "<td>" +
                scopeBadge +
                "</td>" +
                '<td class="mono">' +
                esc(s.process_name ? s.process_name + (s.pid ? " (pid " + s.pid + ")" : "") : "—") +
                "</td></tr>"
              );
            })
            .join("");

    // 2. Services & Containers
    const serviceRows = [];
    units.forEach(function (u) {
      serviceRows.push({
        name: u.name,
        state: u.active_state || "—",
        sub: u.sub_state || u.load_state || "—",
        runtime: "systemd",
      });
    });
    containers.forEach(function (c) {
      serviceRows.push({
        name: c.name + (c.image ? " (" + c.image + ")" : ""),
        state: c.state || "—",
        sub: (c.id || "").slice(0, 12) || "—",
        runtime: c.runtime || "container",
      });
    });

    const filteredServices = serviceRows.filter(function (it) {
      if (!q) {
        return true;
      }
      return [it.name, it.state, it.sub, it.runtime].join(" ").toLowerCase().indexOf(q) !== -1;
    });

    $("inv-count-services").textContent = String(filteredServices.length);
    svcTbody.innerHTML =
      filteredServices.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No systemd units or containers reported (or matching filter).</td></tr>'
        : filteredServices
            .map(function (it) {
              const activeOk = it.state === "active" || it.state === "running";
              return (
                "<tr>" +
                '<td class="mono"><strong>' +
                esc(it.name) +
                "</strong></td>" +
                '<td><span class="badge ' +
                (activeOk ? "badge-ok" : "badge-neutral") +
                '">' +
                esc(it.state) +
                "</span></td>" +
                '<td class="mono">' +
                esc(it.sub) +
                "</td>" +
                '<td><span class="badge badge-neutral">' +
                esc(it.runtime) +
                "</span></td></tr>"
              );
            })
            .join("");

    // 3. Installed OS Packages (capped to 300 rendered rows for crisp DOM responsiveness)
    const filteredPkgs = packages.filter(function (p) {
      if (!q) {
        return true;
      }
      return [p.name, p.version, p.architecture, p.manager].join(" ").toLowerCase().indexOf(q) !== -1;
    });

    $("inv-count-packages").textContent = String(filteredPkgs.length);
    const cappedPkgs = filteredPkgs.slice(0, 300);
    $("inv-packages-showing").textContent =
      filteredPkgs.length > cappedPkgs.length
        ? "Showing first " + cappedPkgs.length + " of " + filteredPkgs.length + " matching packages (refine search to narrow)"
        : "Showing " + filteredPkgs.length + " package" + (filteredPkgs.length === 1 ? "" : "s");

    pkgTbody.innerHTML =
      cappedPkgs.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No installed packages match filter.</td></tr>'
        : cappedPkgs
            .map(function (p) {
              return (
                "<tr>" +
                '<td class="mono"><strong>' +
                esc(p.name) +
                "</strong></td>" +
                '<td class="mono">' +
                esc(p.version) +
                "</td>" +
                '<td class="mono">' +
                esc(p.architecture || "—") +
                "</td>" +
                '<td><span class="badge badge-neutral">' +
                esc(p.manager || "pkg") +
                "</span></td></tr>"
              );
            })
            .join("");
  }

  /* =========================================================================
     VIEW 5: PKI & Revocations
     ========================================================================= */
  function renderPKIView() {
    const q = (state.queries.pki || "").toLowerCase();
    $("pki-stat-agents").textContent = String(state.agents.length);
    $("pki-stat-revoked").textContent = String(state.revocations.length);

    const filteredAgents = state.agents.filter(function (a) {
      if (!q) {
        return true;
      }
      return [a.agent_id, a.role, a.hostname, a.version].join(" ").toLowerCase().indexOf(q) !== -1;
    });

    const agentsTbody = $("pki-agents-tbody");
    if (filteredAgents.length === 0) {
      agentsTbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">' +
        (q ? "No mTLS agent identities match search." : "No mTLS agent certificates have connected yet.") +
        "</td></tr>";
    } else {
      agentsTbody.innerHTML = filteredAgents
        .map(function (a) {
          const roleBadge =
            a.role === "role:starfort"
              ? '<span class="badge badge-info">OU=role:starfort</span>'
              : '<span class="badge badge-warn">OU=role:sapper</span>';
          const lastTs = new Date(a.last_seen_at || 0).getTime();
          const ageSec = Number.isNaN(lastTs) ? 9999 : Math.floor((Date.now() - lastTs) / 1000);
          const dotClass = ageSec <= 45 ? "dot-ok" : "dot-neutral";
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(a.agent_id) +
            "</strong></td>" +
            "<td>" +
            roleBadge +
            "</td>" +
            '<td class="mono">' +
            esc(a.hostname || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(a.version || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(fmtTime(a.registered_at)) +
            "</td>" +
            "<td>" +
            '<span class="status-indicator">' +
            '<span class="status-dot ' +
            dotClass +
            '"></span>' +
            '<span class="mono">' +
            esc(fmtRelativeAge(a.last_seen_at)) +
            ' <span class="muted">(' +
            esc(fmtTime(a.last_seen_at)) +
            ")</span></span>" +
            "</span></td></tr>"
          );
        })
        .join("");
    }

    const filteredRevs = state.revocations.filter(function (r) {
      if (!q) {
        return true;
      }
      return [r.serial_hex, r.reason, r.revoked_at].join(" ").toLowerCase().indexOf(q) !== -1;
    });

    const revTbody = $("revocations-tbody");
    if (filteredRevs.length === 0) {
      revTbody.innerHTML =
        '<tr><td colspan="3" class="empty-cell">' +
        (q ? "No revoked serials match search." : "Zero revoked X.509 certificate serials on record.") +
        "</td></tr>";
    } else {
      revTbody.innerHTML = filteredRevs
        .map(function (r) {
          return (
            "<tr>" +
            '<td class="mono text-danger"><strong>' +
            esc(r.serial_hex) +
            "</strong></td>" +
            "<td>" +
            esc(r.reason || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(fmtTime(r.revoked_at)) +
            "</td></tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
     Navigation, Mobile Sidebar & Slide-Over Sheets
     ========================================================================= */
  function openMobileSidebar() {
    $("app-sidebar").classList.add("is-open");
    $("sidebar-backdrop").classList.remove("hidden");
  }

  function closeMobileSidebar() {
    $("app-sidebar").classList.remove("is-open");
    $("sidebar-backdrop").classList.add("hidden");
  }

  function switchTab(target) {
    if (!VIEW_TITLES[target]) {
      return;
    }
    state.activeTab = target;
    document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
      const active = btn.getAttribute("data-tab") === target;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    Object.keys(VIEW_TITLES).forEach(function (v) {
      const el = $("view-" + v);
      if (el) {
        el.classList.toggle("hidden", v !== target);
      }
    });
    $("mobile-view-label").textContent = VIEW_TITLES[target];
    closeMobileSidebar();
  }

  function openSheet(kind) {
    const map = {
      job: "sheet-job",
      policy: "sheet-policy",
      task: "sheet-task",
    };
    const sheetId = map[kind];
    if (!sheetId) {
      return;
    }
    closeMobileSidebar();
    Object.keys(map).forEach(function (k) {
      $(map[k]).classList.toggle("hidden", k !== kind);
    });
    $("sheet-backdrop").classList.remove("hidden");
    state.activeSheet = kind;

    window.setTimeout(function () {
      if (kind === "job") {
        $("job-target").focus();
      } else if (kind === "policy") {
        $("pol-agent").focus();
      } else if (kind === "task") {
        $("signed-task-json").focus();
      }
    }, 30);
  }

  function closeAllSheets() {
    ["sheet-job", "sheet-policy", "sheet-task"].forEach(function (id) {
      $(id).classList.add("hidden");
    });
    $("sheet-backdrop").classList.add("hidden");
    state.activeSheet = "";
  }

  /* =========================================================================
     Signed Task Client-Side JSON Structure Preview
     ========================================================================= */
  function checkBase64Ed25519Sig(b64) {
    if (!b64 || typeof b64 !== "string") {
      return false;
    }
    try {
      const bin = window.atob(b64.trim());
      return bin.length === 64;
    } catch (_) {
      return false;
    }
  }

  function updateSignedTaskPreview() {
    const box = $("signed-task-preview");
    const raw = ($("signed-task-json").value || "").trim();
    if (!raw) {
      box.innerHTML =
        '<div class="task-preview-empty muted">Paste or load a signed JSON task to preview its structure before dispatch.</div>';
      return;
    }
    let parsed = null;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      box.innerHTML = '<div class="text-danger">Invalid JSON syntax: ' + esc(err.message) + "</div>";
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      box.innerHTML = '<div class="text-danger">Expected a JSON object representing SignedRemediationTask.</div>';
      return;
    }

    const sigOk = checkBase64Ed25519Sig(parsed.signature);
    const sigLabel = sigOk
      ? '<span class="badge badge-ok">64-byte Ed25519 Base64 OK</span>'
      : '<span class="badge badge-danger">Missing or malformed signature</span>';
    const paramSummary = formatActionParamsSummary(parsed.action, parsed.parameters);

    box.innerHTML =
      '<div class="task-preview-grid">' +
      '<span class="task-preview-key">Task ID</span><span class="task-preview-val">' +
      esc(parsed.task_id || "—") +
      "</span>" +
      '<span class="task-preview-key">Target Agent</span><span class="task-preview-val">' +
      esc(parsed.target_agent_id || "—") +
      "</span>" +
      '<span class="task-preview-key">Action Enum</span><span class="task-preview-val">' +
      esc(parsed.action || "—") +
      "</span>" +
      '<span class="task-preview-key">Parameters</span><span class="task-preview-val">' +
      esc(paramSummary) +
      "</span>" +
      '<span class="task-preview-key">Expires (UTC)</span><span class="task-preview-val">' +
      esc(fmtTime(parsed.expires_at)) +
      "</span>" +
      '<span class="task-preview-key">Signature</span><span class="task-preview-val">' +
      sigLabel +
      "</span>" +
      "</div>";
  }

  /* =========================================================================
     CSV Parsers & Clipboard Helper
     ========================================================================= */
  function parsePortsCSV(raw) {
    return String(raw || "")
      .split(",")
      .map(function (s) {
        return parseInt(s.trim(), 10);
      })
      .filter(function (n) {
        return Number.isInteger(n) && n >= 1 && n <= 65535;
      });
  }

  function parseStringsCSV(raw) {
    return String(raw || "")
      .split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);
  }

  function copyCommandToClipboard(cmd) {
    if (!cmd) {
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(cmd).then(
        function () {
          showToast("Copied offline vauban-ctl command to clipboard.", "ok");
        },
        function () {
          window.prompt("Copy offline vauban-ctl command:", cmd);
        }
      );
    } else {
      window.prompt("Copy offline vauban-ctl command:", cmd);
    }
  }

  /* =========================================================================
     Event Wiring & Keyboard Shortcuts
     ========================================================================= */
  function isTypingTarget(el) {
    if (!el) {
      return false;
    }
    const tag = (el.tagName || "").toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
  }

  function focusActiveViewSearch() {
    let view = state.activeTab;
    if (view === "overview") {
      const hasOpenFindings = state.findings.some(function (f) {
        return f.status === "open";
      });
      view = hasOpenFindings ? "remediation" : "topology";
      switchTab(view);
    }
    const searchInput = document.querySelector('[data-view-search="' + view + '"]');
    if (searchInput) {
      searchInput.focus();
      searchInput.select();
    }
  }

  function setupEvents() {
    state.token = (window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "").trim();

    // Authentication Gate
    $("auth-toggle-vis").addEventListener("click", function () {
      const inp = $("auth-token-field");
      const isPwd = inp.type === "password";
      inp.type = isPwd ? "text" : "password";
      $("auth-toggle-vis").textContent = isPwd ? "Hide" : "Show";
    });

    $("auth-login-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const candidate = ($("auth-token-field").value || "").trim();
      if (!candidate) {
        showAuthModal("Enter a non-empty Admin Bearer Token.");
        return;
      }
      const btn = $("auth-submit-btn");
      btn.disabled = true;
      btn.textContent = "Authenticating…";
      try {
        const ok = await refreshAll(candidate, false);
        if (ok) {
          $("auth-token-field").value = "";
          showToast("Authenticated with Vauban Admin Control Plane.", "ok");
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Unlock Control Plane";
      }
    });

    $("lock-session-btn").addEventListener("click", function () {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      state.token = "";
      state.authenticated = false;
      state.agents = [];
      state.inventories = [];
      state.policies = [];
      state.jobs = [];
      state.reports = [];
      state.findings = [];
      state.tasks = [];
      state.revocations = [];
      setSyncError("");
      renderAllViews();
      showAuthModal("");
    });

    // Sync Controls & Error Bar
    $("refresh-btn").addEventListener("click", function () {
      refreshAll(undefined, true);
    });
    $("mobile-sync-btn").addEventListener("click", function () {
      refreshAll(undefined, true);
    });
    $("sync-retry-btn").addEventListener("click", function () {
      refreshAll(undefined, true);
    });
    $("sync-error-dismiss").addEventListener("click", function () {
      setSyncError("");
    });

    $("autorefresh-toggle").addEventListener("change", function (ev) {
      if (state.timerId) {
        window.clearInterval(state.timerId);
        state.timerId = null;
      }
      if (ev.target.checked) {
        state.timerId = window.setInterval(function () {
          if (state.authenticated) {
            refreshAll(undefined, false);
          }
        }, 8000);
        showToast("Enabled 8s automatic background sync.", "info");
      } else {
        showToast("Paused automatic background sync.", "info");
      }
    });

    // Mobile Sidebar Toggle
    $("sidebar-open-btn").addEventListener("click", openMobileSidebar);
    $("sidebar-close-btn").addEventListener("click", closeMobileSidebar);
    $("sidebar-backdrop").addEventListener("click", closeMobileSidebar);

    // Primary Sidebar Tabs
    document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    // Sidebar Quick Action Sheet Openers
    $("open-job-sheet-btn").addEventListener("click", function () {
      openSheet("job");
    });
    $("open-policy-sheet-btn").addEventListener("click", function () {
      openSheet("policy");
    });
    $("open-task-sheet-btn").addEventListener("click", function () {
      openSheet("task");
    });

    $("sheet-backdrop").addEventListener("click", closeAllSheets);
    document.querySelectorAll("[data-close-sheet]").forEach(function (btn) {
      btn.addEventListener("click", closeAllSheets);
    });

    // View Search Inputs
    document.querySelectorAll("[data-view-search]").forEach(function (inp) {
      inp.addEventListener("input", function () {
        const view = inp.getAttribute("data-view-search");
        state.queries[view] = inp.value || "";
        if (view === "topology") {
          renderTopologyView();
        } else if (view === "posture") {
          renderPostureView();
        } else if (view === "remediation") {
          renderRemediationView();
        } else if (view === "inventory") {
          renderInventoryView();
        } else if (view === "pki") {
          renderPKIView();
        }
      });
    });

    // Topology Port Filter Chips
    $("topology-filter-group").addEventListener("click", function (ev) {
      const chip = ev.target.closest("[data-port-filter]");
      if (!chip) {
        return;
      }
      state.portFilter = chip.getAttribute("data-port-filter");
      document.querySelectorAll("[data-port-filter]").forEach(function (c) {
        c.classList.toggle("active", c === chip);
      });
      renderTopologyView();
    });

    // Remediation Finding Filter Chips
    $("finding-filter-group").addEventListener("click", function (ev) {
      const chip = ev.target.closest("[data-finding-filter]");
      if (!chip) {
        return;
      }
      state.findingFilter = chip.getAttribute("data-finding-filter");
      document.querySelectorAll("[data-finding-filter]").forEach(function (c) {
        c.classList.toggle("active", c === chip);
      });
      renderRemediationView();
    });

    // Interactive Offline Command Builder Inputs
    [
      "bld-agent",
      "bld-action",
      "bld-fw-dir",
      "bld-fw-dec",
      "bld-fw-proto",
      "bld-fw-cidr",
      "bld-fw-port",
      "bld-svc-unit",
      "bld-pkg-name",
      "bld-pkg-ver",
      "bld-key-path",
      "bld-ttl",
      "bld-delivery",
    ].forEach(function (id) {
      const el = $(id);
      if (el) {
        el.addEventListener("input", renderCommandBuilder);
        el.addEventListener("change", renderCommandBuilder);
      }
    });

    $("bld-copy-btn").addEventListener("click", function () {
      if (state.builderCommand) {
        copyCommandToClipboard(state.builderCommand);
      }
    });

    // Inventory Host Picker & Segmented Sub-Tabs
    $("inventory-host-select").addEventListener("change", function (ev) {
      state.selectedInventoryAgent = ev.target.value;
      renderInventoryView();
    });

    $("inventory-subtabs").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-inv-tab]");
      if (btn) {
        switchInventorySubTab(btn.getAttribute("data-inv-tab"));
      }
    });

    // Policy Sheet Agent Picker Auto-Fill
    $("pol-agent-select").addEventListener("change", function (ev) {
      const chosen = ev.target.value;
      if (!chosen) {
        return;
      }
      $("pol-agent").value = chosen;
      const existing = state.policies.find(function (p) {
        return p.agent_id === chosen;
      });
      if (existing) {
        $("pol-targets").value = (existing.external_targets || []).join(", ");
        $("pol-ports").value = (existing.intended_public_ports || []).join(", ");
      } else {
        const inv = state.inventories.find(function (i) {
          return i.agent_id === chosen;
        });
        $("pol-targets").value = inv && inv.hostname ? inv.hostname : "";
        $("pol-ports").value = "";
      }
    });

    // Signed Task File Loader & Live Preview
    $("signed-task-json").addEventListener("input", updateSignedTaskPreview);

    $("signed-task-file").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) {
        return;
      }
      if (file.size > 512 * 1024) {
        showToast("JSON file exceeds 512 KiB limit.", "danger");
        ev.target.value = "";
        return;
      }
      const reader = new FileReader();
      reader.addEventListener("load", function () {
        $("signed-task-json").value = String(reader.result || "");
        $("signed-task-filename").textContent = "Loaded: " + file.name;
        updateSignedTaskPreview();
      });
      reader.addEventListener("error", function () {
        showToast("Failed to read local JSON file.", "danger");
      });
      reader.readAsText(file);
    });

    // Delegated Click Actions across Cards, Tables & Sheets
    document.body.addEventListener("click", async function (ev) {
      const openSheetTrigger = ev.target.closest("[data-open-sheet]");
      if (openSheetTrigger) {
        openSheet(openSheetTrigger.getAttribute("data-open-sheet"));
        return;
      }

      const jumpTabTrigger = ev.target.closest("[data-jump-tab]");
      if (jumpTabTrigger) {
        switchTab(jumpTabTrigger.getAttribute("data-jump-tab"));
        return;
      }

      const portPresetBtn = ev.target.closest("[data-set-ports]");
      if (portPresetBtn) {
        $("job-ports").value = portPresetBtn.getAttribute("data-set-ports") || "";
        return;
      }

      const jobPresetChip = ev.target.closest(".job-preset-chip");
      if (jobPresetChip) {
        $("job-target").value = jobPresetChip.getAttribute("data-preset-target") || "";
        const presetPorts = jobPresetChip.getAttribute("data-preset-ports");
        if (presetPorts) {
          $("job-ports").value = presetPorts;
        }
        return;
      }

      const copyBtn = ev.target.closest(".copy-cmd-btn");
      if (copyBtn) {
        copyCommandToClipboard(copyBtn.getAttribute("data-cmd") || "");
        return;
      }

      const loadBuilderBtn = ev.target.closest(".load-builder-btn");
      if (loadBuilderBtn) {
        loadFindingIntoBuilder(
          loadBuilderBtn.getAttribute("data-agent") || "",
          loadBuilderBtn.getAttribute("data-category") || "",
          loadBuilderBtn.getAttribute("data-port") || ""
        );
        return;
      }

      const editPolBtn = ev.target.closest(".edit-host-policy-btn");
      if (editPolBtn) {
        $("pol-agent").value = editPolBtn.getAttribute("data-agent") || "";
        $("pol-targets").value = editPolBtn.getAttribute("data-targets") || "";
        $("pol-ports").value = editPolBtn.getAttribute("data-ports") || "";
        openSheet("policy");
        return;
      }

      const mapTargetBtn = ev.target.closest(".open-policy-for-target-btn");
      if (mapTargetBtn) {
        const starforts = knownStarfortIDs();
        $("pol-agent").value = starforts.length > 0 ? starforts[0] : "";
        $("pol-targets").value = mapTargetBtn.getAttribute("data-target") || "";
        $("pol-ports").value = "";
        openSheet("policy");
        return;
      }

      const quickAuditBtn = ev.target.closest(".quick-audit-host-btn");
      if (quickAuditBtn) {
        const target = quickAuditBtn.getAttribute("data-target") || "";
        const ports = parsePortsCSV(quickAuditBtn.getAttribute("data-ports") || "80,443");
        if (!target || ports.length === 0) {
          return;
        }
        quickAuditBtn.disabled = true;
        try {
          const jobId = "job-ui-" + Date.now();
          await apiFetch("/api/v1/admin/jobs", {
            method: "POST",
            body: {
              job_id: jobId,
              target_host: target,
              ports: ports,
              check_tls: true,
              check_http_headers: true,
            },
          });
          showToast("Dispatched perimeter audit " + jobId + " for " + target + ".", "ok");
          await refreshAll(undefined, false);
        } catch (err) {
          showToast("Failed to dispatch audit: " + err.message, "danger");
        } finally {
          quickAuditBtn.disabled = false;
        }
      }
    });

    // Form 1: Enqueue Perimeter Job
    $("enqueue-job-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const ports = parsePortsCSV($("job-ports").value);
      const target = ($("job-target").value || "").trim();
      if (!target || ports.length === 0) {
        showToast("Provide a valid target host and at least one TCP port.", "warn");
        return;
      }
      try {
        const jobId = "job-ui-" + Date.now();
        await apiFetch("/api/v1/admin/jobs", {
          method: "POST",
          body: {
            job_id: jobId,
            target_host: target,
            ports: ports,
            check_tls: $("job-tls").checked,
            check_http_headers: $("job-http").checked,
          },
        });
        closeAllSheets();
        showToast("Enqueued perimeter audit job " + jobId + " for " + target + ".", "ok");
        await refreshAll(undefined, false);
      } catch (err) {
        showToast("Failed to enqueue job: " + err.message, "danger");
      }
    });

    // Form 2: Upsert Host Exposure Policy
    $("upsert-policy-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const agentId = ($("pol-agent").value || "").trim();
      if (!agentId) {
        showToast("Starfort Agent ID is required.", "warn");
        return;
      }
      try {
        await apiFetch("/api/v1/admin/policies", {
          method: "PUT",
          body: {
            agent_id: agentId,
            external_targets: parseStringsCSV($("pol-targets").value),
            intended_public_ports: parsePortsCSV($("pol-ports").value),
          },
        });
        closeAllSheets();
        showToast("Saved exposure policy for " + agentId + ".", "ok");
        await refreshAll(undefined, false);
      } catch (err) {
        showToast("Policy update failed: " + err.message, "danger");
      }
    });

    // Form 3: Submit Pre-Signed Remediation Task JSON
    $("submit-signed-task-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const raw = ($("signed-task-json").value || "").trim();
      let parsed = null;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        showToast("Invalid JSON payload: " + err.message, "danger");
        return;
      }
      try {
        await apiFetch("/api/v1/admin/tasks", {
          method: "POST",
          body: parsed,
        });
        $("signed-task-json").value = "";
        $("signed-task-file").value = "";
        $("signed-task-filename").textContent = "Or paste signed JSON below";
        updateSignedTaskPreview();
        closeAllSheets();
        switchTab("remediation");
        showToast("Verified Ed25519 signature and queued task " + (parsed.task_id || "") + ".", "ok");
        await refreshAll(undefined, false);
      } catch (err) {
        showToast("Signed task rejected: " + err.message, "danger");
      }
    });

    // Form 4: Revoke Certificate Serial
    $("revoke-cert-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const serial = ($("revoke-serial-input").value || "").trim();
      const reason = ($("revoke-reason-input").value || "").trim();
      if (!HEX_SERIAL_RE.test(serial)) {
        showToast("Enter a valid hexadecimal certificate serial number.", "warn");
        return;
      }
      if (!$("revoke-confirm-check").checked) {
        showToast("Confirm permanent revocation before submitting.", "warn");
        return;
      }
      try {
        await apiFetch("/api/v1/admin/revocations", {
          method: "POST",
          body: {
            serial_hex: serial,
            reason: reason,
          },
        });
        $("revoke-serial-input").value = "";
        $("revoke-reason-input").value = "";
        $("revoke-confirm-check").checked = false;
        showToast("Revoked certificate serial " + serial + ".", "ok");
        await refreshAll(undefined, false);
      } catch (err) {
        showToast("Certificate revocation failed: " + err.message, "danger");
      }
    });

    // Global Keyboard Shortcuts: /, Escape, r
    document.addEventListener("keydown", function (ev) {
      const authOpen = !$("auth-modal").classList.contains("hidden");

      if (ev.key === "Escape") {
        if (state.activeSheet) {
          ev.preventDefault();
          closeAllSheets();
          return;
        }
        if ($("app-sidebar").classList.contains("is-open")) {
          ev.preventDefault();
          closeMobileSidebar();
          return;
        }
        if (document.activeElement && isTypingTarget(document.activeElement) && !authOpen) {
          document.activeElement.blur();
        }
        return;
      }

      if (authOpen || ev.ctrlKey || ev.metaKey || ev.altKey || isTypingTarget(ev.target)) {
        return;
      }

      if (ev.key === "/") {
        ev.preventDefault();
        focusActiveViewSearch();
      } else if (ev.key === "r" || ev.key === "R") {
        if (ev.key === "r" && state.authenticated) {
          ev.preventDefault();
          refreshAll(undefined, true);
        }
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupEvents();
    renderAllViews();
    refreshAll(undefined, false);
    state.timerId = window.setInterval(function () {
      if (state.authenticated) {
        refreshAll(undefined, false);
      }
    }, 8000);
  });
})();
