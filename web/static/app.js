/* Vauban Control Plane — Zero-CDN Dark-Mode Operational Console */
(function () {
  "use strict";

  const TOKEN_STORAGE_KEY = "vauban_admin_bearer_token";
  const SAFE_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;

  const state = {
    token: "",
    authenticated: false,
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
    inventoryQuery: "",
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
      return "-";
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
    return Math.floor(sec / 3600) + "h ago";
  }

  function showAuthModal(errMsg) {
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
    $("auth-state-badge").className = "pill pill-warn";
    $("auth-state-badge").textContent = "Auth Required";
    window.setTimeout(function () {
      $("auth-token-field").focus();
    }, 30);
  }

  function hideAuthModal() {
    $("auth-modal").classList.add("hidden");
    $("auth-modal-error").textContent = "";
    $("auth-modal-error").classList.add("hidden");
    $("auth-state-badge").className = "pill pill-ok";
    $("auth-state-badge").textContent = "Authenticated";
  }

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

  function showError(msg) {
    const el = $("error-banner");
    if (!msg) {
      el.textContent = "";
      el.classList.add("hidden");
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function showNotice(msg) {
    const el = $("notice-banner");
    el.textContent = msg;
    el.classList.remove("hidden");
    window.setTimeout(function () {
      el.classList.add("hidden");
    }, 4500);
  }

  function renderAllViews() {
    renderKPIs();
    renderTopologyView();
    renderPostureView();
    renderRemediationView();
    renderInventoryView();
    renderPKIView();
  }

  async function refreshAll(overrideToken) {
    const candidateToken = overrideToken !== undefined ? overrideToken : state.token;
    if (!candidateToken) {
      renderAllViews();
      showAuthModal("");
      return false;
    }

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
      showError("");

      const badge = $("conn-badge");
      badge.className = "pill pill-ok";
      badge.textContent = "Live · " + new Date().toISOString().slice(11, 19) + " UTC";

      renderAllViews();
      return true;
    } catch (err) {
      const badge = $("conn-badge");
      if (err.status === 401 || err.status === 403) {
        state.authenticated = false;
        badge.className = "pill pill-warn";
        badge.textContent = "Locked";
        renderAllViews();
        showAuthModal("Authentication rejected: " + err.message);
        return false;
      }
      badge.className = "pill pill-danger";
      badge.textContent = "Sync Error";
      showError("Control plane sync failed: " + err.message);
      return false;
    }
  }

  function renderKPIs() {
    const starfortCount = state.agents.filter(function (a) {
      return a.role === "role:starfort";
    }).length;
    const sapperCount = state.agents.filter(function (a) {
      return a.role === "role:sapper";
    }).length;

    $("arch-starfort-count").textContent = starfortCount + (starfortCount === 1 ? " internal agent" : " internal agents");
    $("arch-policy-count").textContent = state.policies.length + (state.policies.length === 1 ? " host policy" : " host policies");
    $("arch-sapper-count").textContent = sapperCount + (sapperCount === 1 ? " external auditor" : " external auditors");

    const openFindings = state.findings.filter(function (f) {
      return f.status === "open";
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

    // Compute Posture Score & Verdict
    const postureCard = $("kpi-posture-card");
    const postureBar = $("kpi-posture-bar");
    if (!state.authenticated) {
      postureCard.className = "kpi-card kpi-accent";
      $("kpi-posture").textContent = "LOCKED";
      postureBar.value = 0;
      $("kpi-posture-sub").textContent = "Sign in to load live telemetry";
    } else if (state.agents.length === 0 && state.reports.length === 0) {
      postureCard.className = "kpi-card kpi-accent";
      $("kpi-posture").textContent = "AWAITING";
      postureBar.value = 25;
      $("kpi-posture-sub").textContent = "Waiting for first agent poll";
    } else {
      const score = Math.max(5, 100 - exposures * 35 - drifts * 12);
      postureBar.value = score;
      if (exposures > 0) {
        postureCard.className = "kpi-card kpi-danger";
        $("kpi-posture").textContent = "EXPOSED (" + score + "%)";
        $("kpi-posture-sub").textContent = exposures + " unintended port(s) reachable externally";
      } else if (drifts > 0) {
        postureCard.className = "kpi-card kpi-warn";
        $("kpi-posture").textContent = "DRIFT (" + score + "%)";
        $("kpi-posture-sub").textContent = "Zero unexpected ports · " + drifts + " TLS/header drift(s)";
      } else {
        postureCard.className = "kpi-card kpi-ok";
        $("kpi-posture").textContent = "VERIFIED (100%)";
        $("kpi-posture-sub").textContent = "Perimeter matches intended_public policy";
      }
    }

    $("kpi-agents").textContent = String(state.agents.length);
    $("kpi-agents-sub").textContent = starfortCount + " starfort · " + sapperCount + " sapper";
    $("kpi-exposures").textContent = String(exposures);
    $("kpi-exposures-sub").textContent =
      resolvedFindings.length > 0 ? resolvedFindings.length + " verified resolved" : "Reachable & not intended_public";
    $("kpi-drifts").textContent = String(drifts);
    $("kpi-drifts-sub").textContent = state.reports.length + " perimeter report(s) correlated";
    $("kpi-tasks").textContent = String(state.tasks.length);
    $("kpi-tasks-sub").textContent = verifyJobs + " auto-verification job(s)";
    $("kpi-footprint").textContent = String(totalSockets);
    $("kpi-footprint-sub").textContent = totalSockets + " listening sockets · " + totalPackages + " OS packages";

    // Tab count badges
    $("badge-tab-topology").textContent = String(state.inventories.length || state.reports.length);
    const postureCount = state.reports.reduce(function (acc, r) {
      return acc + ((r.tls_findings || []).length + (r.http_findings || []).length);
    }, 0);
    $("badge-tab-posture").textContent = String(postureCount);

    const remBadge = $("badge-tab-remediation");
    remBadge.textContent = String(openFindings.length);
    remBadge.classList.toggle("tab-badge-alert", openFindings.length > 0);

    $("badge-tab-inventory").textContent = String(totalPackages + totalSockets);
    $("badge-tab-pki").textContent = String(state.revocations.length);
  }

  function isLoopbackAddr(addr) {
    return addr === "127.0.0.1" || addr === "::1" || (addr && addr.indexOf("127.") === 0);
  }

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
    const isUnexpectedExposure = Boolean(entry.external && entry.external.reachable && !isIntended);
    if (isUnexpectedExposure) {
      return { kind: "exposure", badge: '<span class="pill pill-danger">UNEXPECTED EXPOSURE</span>' };
    }
    if (entry.external && entry.external.reachable && isIntended) {
      return { kind: "public", badge: '<span class="pill pill-ok">Intended Public</span>' };
    }
    if (allLoopback) {
      return { kind: "loopback", badge: '<span class="pill pill-neutral">Loopback Bound (127.0.0.1 / ::1)</span>' };
    }
    if (entry.external && !entry.external.reachable) {
      return { kind: "filtered", badge: '<span class="pill pill-info">Firewall Filtered / Closed</span>' };
    }
    return { kind: "unverified", badge: '<span class="pill pill-neutral">Pending External Probe</span>' };
  }

  function renderTopologyView() {
    const root = $("topology-matrix-root");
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

      const portMap = new Map();
      (inv.listening_sockets || []).forEach(function (sock) {
        // Hide Docker internal embedded DNS resolver sockets on 127.0.0.11 unless viewing deep inventory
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
            error: pr.error,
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
        visibleCount++;

        const internalBadges = entry.internal.length
          ? entry.internal
              .map(function (s) {
                const bindClass = isLoopbackAddr(s.local_address) ? "pill-neutral" : "pill-info";
                const proc = s.process_name ? " · " + esc(s.process_name) + (s.pid ? "#" + esc(s.pid) : "") : "";
                return (
                  '<span class="pill ' +
                  bindClass +
                  '">' +
                  esc(s.protocol) +
                  " " +
                  esc(s.local_address) +
                  ":" +
                  esc(s.port) +
                  proc +
                  "</span>"
                );
              })
              .join(" ")
          : '<span class="muted">Not listening internally</span>';

        let extCell = '<span class="muted">Not probed yet</span>';
        if (entry.external) {
          if (entry.external.reachable) {
            extCell =
              '<span class="pill ' +
              (isIntended ? "pill-ok" : "pill-danger") +
              '">REACHABLE on ' +
              esc(entry.external.targetHost) +
              " (" +
              esc(entry.external.latencyMs || 0) +
              " ms)</span>";
          } else {
            extCell = '<span class="pill pill-neutral">Blocked / Closed (' + esc(entry.external.targetHost) + ")</span>";
          }
        }

        let quickFix = "";
        if (verdict.kind === "exposure" && SAFE_IDENT_RE.test(inv.agent_id)) {
          const signCmd =
            "vauban-ctl sign -key admin_ed25519.key -agent " +
            inv.agent_id +
            " -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port " +
            port +
            " -submit";
          quickFix =
            ' <button type="button" class="btn btn-danger btn-mini copy-cmd-btn" data-cmd="' +
            esc(signCmd) +
            '">Copy Block Cmd</button>';
        }

        rowsHTML +=
          '<tr class="' +
          (verdict.kind === "exposure" ? "row-exposure" : "") +
          '">' +
          '<td class="mono"><strong>' +
          esc(port) +
          "</strong></td>" +
          "<td>" +
          internalBadges +
          "</td>" +
          "<td>" +
          (isIntended ? '<span class="pill pill-ok">intended_public</span>' : '<span class="pill pill-neutral">internal_only</span>') +
          "</td>" +
          "<td>" +
          extCell +
          "</td>" +
          "<td>" +
          verdict.badge +
          quickFix +
          "</td>" +
          "</tr>";
      });

      if (visibleCount === 0) {
        rowsHTML = '<tr><td colspan="5" class="empty-cell">No ports match the active filter on this host.</td></tr>';
      }

      const extTargetsList = pol && pol.external_targets && pol.external_targets.length ? pol.external_targets : [];
      const extTargetsStr = extTargetsList.length ? extTargetsList.join(", ") : inv.hostname;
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
        '<div class="card">' +
          '<div class="host-card-header">' +
          '<div class="host-title">' +
          '<span class="pill pill-info">starfort</span>' +
          "<h3>" +
          esc(inv.agent_id) +
          "</h3>" +
          '<span class="pill pill-neutral">' +
          esc(inv.hostname) +
          "</span>" +
          (osDesc ? '<span class="host-meta">' + esc(osDesc) + "</span>" : "") +
          "</div>" +
          '<div class="host-actions">' +
          '<span class="host-meta">External Target: <code>' +
          esc(extTargetsStr) +
          "</code></span>" +
          '<button type="button" class="btn btn-secondary btn-compact edit-host-policy-btn" ' +
          'data-agent="' +
          esc(inv.agent_id) +
          '" data-targets="' +
          esc(extTargetsList.join(",")) +
          '" data-ports="' +
          esc(intendedPorts.join(",")) +
          '">Edit Policy</button>' +
          (extTargetsList.length > 0
            ? '<button type="button" class="btn btn-primary btn-compact quick-audit-host-btn" ' +
              'data-target="' +
              esc(extTargetsList[0]) +
              '" data-ports="' +
              esc((nonLoopbackPorts.length ? nonLoopbackPorts : [80, 443]).join(",")) +
              '">Re-Audit Now</button>'
            : "") +
          "</div>" +
          "</div>" +
          '<div class="table-wrap"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Internal Bind (starfort /proc/net)</th><th>Exposure Policy</th><th>External Probe (sapper)</th><th>Posture Verdict</th></tr></thead>" +
          "<tbody>" +
          rowsHTML +
          "</tbody></table></div></div>"
      );
    });

    // Standalone sapper perimeter reports without a mapped starfort inventory
    state.reports.forEach(function (rep) {
      if (matchedReportTargets.has(String(rep.target_host).toLowerCase())) {
        return;
      }
      let rows = "";
      (rep.port_results || []).forEach(function (pr) {
        rows +=
          "<tr>" +
          '<td class="mono"><strong>' +
          esc(pr.port) +
          "</strong></td>" +
          '<td><span class="muted">No starfort agent mapped</span></td>' +
          '<td><span class="pill pill-neutral">unmapped</span></td>' +
          "<td>" +
          (pr.reachable
            ? '<span class="pill pill-warn">REACHABLE (' + esc(pr.latency_ms || 0) + " ms)</span>"
            : '<span class="pill pill-neutral">Closed / Filtered</span>') +
          "</td>" +
          "<td>" +
          (pr.reachable ? '<span class="pill pill-warn">External Only</span>' : '<span class="pill pill-ok">Closed</span>') +
          "</td></tr>";
      });
      cardsHTML.push(
        '<div class="card">' +
          '<div class="host-card-header">' +
          '<div class="host-title"><span class="pill pill-warn">sapper target</span><h3>' +
          esc(rep.target_host) +
          '</h3></div><div class="host-meta">Audited by <code>' +
          esc(rep.agent_id) +
          "</code></div></div>" +
          '<div class="table-wrap"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Internal Bind</th><th>Policy</th><th>External Probe (sapper)</th><th>Verdict</th></tr></thead>" +
          "<tbody>" +
          (rows || '<tr><td colspan="5" class="empty-cell">No port probes recorded.</td></tr>') +
          "</tbody></table></div></div>"
      );
    });

    root.innerHTML =
      cardsHTML.length > 0
        ? cardsHTML.join("")
        : '<div class="card"><p class="empty-cell">' +
          (state.authenticated
            ? "No host inventories or perimeter audit reports received yet. Waiting for starfort / sapper mTLS check-in."
            : "Console locked — authenticate with your Admin Bearer Token to view topology telemetry.") +
          "</p></div>";

    // Connected mTLS fleet table
    const agentsTbody = $("agents-tbody");
    if (state.agents.length === 0) {
      agentsTbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">' +
        (state.authenticated ? "No mTLS agents have checked in yet." : "Authenticate to inspect connected mTLS agents.") +
        "</td></tr>";
    } else {
      agentsTbody.innerHTML = state.agents
        .map(function (a) {
          const roleClass = a.role === "role:starfort" ? "pill-info" : "pill-warn";
          const lastTs = new Date(a.last_seen_at || 0).getTime();
          const ageSec = Number.isNaN(lastTs) ? 9999 : Math.floor((Date.now() - lastTs) / 1000);
          const liveBadge =
            ageSec <= 45
              ? '<span class="pill pill-ok">Online · ' + esc(fmtRelativeAge(a.last_seen_at)) + "</span>"
              : '<span class="pill pill-neutral">' + esc(fmtRelativeAge(a.last_seen_at)) + "</span>";
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(a.agent_id) +
            "</strong></td>" +
            '<td><span class="pill ' +
            roleClass +
            '">' +
            esc(a.role) +
            "</span></td>" +
            '<td class="mono">' +
            esc(a.hostname || "-") +
            "</td>" +
            '<td class="mono">' +
            esc(a.version || "-") +
            "</td>" +
            '<td class="mono">' +
            esc(fmtTime(a.registered_at)) +
            "</td>" +
            "<td>" +
            liveBadge +
            ' <span class="mono muted">' +
            esc(fmtTime(a.last_seen_at)) +
            "</span></td></tr>"
          );
        })
        .join("");
    }
  }

  function headerBadge(hc, label) {
    if (hc && hc.present) {
      return '<span class="pill pill-ok" title="' + esc(hc.value || "") + '">OK</span>';
    }
    return '<span class="pill pill-danger">MISSING ' + esc(label) + "</span>";
  }

  function renderPostureView() {
    const tlsRows = [];
    const hdrRows = [];
    let tlsTotal = 0;
    let certIssues = 0;
    let hdrIssues = 0;
    let bannerLeaks = 0;

    state.reports.forEach(function (rep) {
      const txtBadge = rep.ownership_verified
        ? '<span class="pill pill-ok">_vauban-verify OK</span>'
        : '<span class="pill pill-neutral">Allowed Lab IP</span>';

      (rep.tls_findings || []).forEach(function (tf) {
        tlsTotal++;
        const strongProto = tf.protocol_version === "TLS 1.3" || tf.protocol_version === "TLS 1.2";
        const protoBadge =
          '<span class="pill ' +
          (tf.protocol_version === "TLS 1.3" ? "pill-ok" : strongProto ? "pill-info" : "pill-danger") +
          '">' +
          esc(tf.protocol_version) +
          "</span>";

        const chainBadge = tf.verified_chain
          ? '<span class="pill pill-ok">Verified Chain</span>'
          : '<span class="pill pill-danger">Unverified Chain</span>';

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

        let expBadge = "";
        if (tf.expired || days <= 0) {
          expBadge = '<span class="pill pill-danger">EXPIRED (' + esc(days) + "d)</span>";
        } else if (days <= 14) {
          expBadge = '<span class="pill pill-danger">' + esc(days) + " days left (&le;14d!)</span>";
        } else {
          expBadge = '<span class="pill pill-ok">' + esc(days) + " days remaining</span>";
        }

        const sans = (tf.sans || []).length ? " · SANs: " + tf.sans.join(", ") : "";

        tlsRows.push(
          "<tr>" +
            '<td class="mono"><strong>' +
            esc(rep.target_host) +
            ":" +
            esc(tf.port) +
            "</strong></td>" +
            "<td>" +
            txtBadge +
            "</td>" +
            "<td>" +
            protoBadge +
            ' <span class="mono muted">' +
            esc(tf.cipher_suite || "") +
            "</span></td>" +
            '<td class="mono">' +
            esc(tf.subject || "-") +
            '<span class="muted">' +
            esc(sans) +
            "</span></td>" +
            "<td>" +
            chainBadge +
            "</td>" +
            '<td class="mono">' +
            esc(tf.issuer) +
            "</td>" +
            "<td>" +
            expBadge +
            "</td></tr>"
        );
      });

      (rep.http_findings || []).forEach(function (hf) {
        const missingAny =
          !(hf.hsts && hf.hsts.present) ||
          !(hf.csp && hf.csp.present) ||
          !(hf.x_frame_options && hf.x_frame_options.present) ||
          !(hf.x_content_type_options && hf.x_content_type_options.present);
        if (missingAny) {
          hdrIssues++;
        }
        if (hf.server_banner_exposed) {
          bannerLeaks++;
        }

        const bannerBadge = hf.server_banner_exposed
          ? '<span class="pill pill-warn">Exposed: ' + esc(hf.server_banner) + "</span>"
          : '<span class="pill pill-ok">Hidden</span>';

        hdrRows.push(
          "<tr>" +
            '<td class="mono"><strong>' +
            esc(rep.target_host) +
            ":" +
            esc(hf.port) +
            "</strong></td>" +
            '<td class="mono"><span class="pill pill-info">' +
            esc(hf.status_code) +
            "</span></td>" +
            "<td>" +
            headerBadge(hf.hsts, "HSTS") +
            "</td>" +
            "<td>" +
            headerBadge(hf.csp, "CSP") +
            "</td>" +
            "<td>" +
            headerBadge(hf.x_frame_options, "XFO") +
            "</td>" +
            "<td>" +
            headerBadge(hf.x_content_type_options, "XCTO") +
            "</td>" +
            "<td>" +
            (hf.referrer_policy && hf.referrer_policy.present
              ? '<span class="pill pill-ok">OK</span>'
              : '<span class="pill pill-neutral">Optional</span>') +
            "</td>" +
            "<td>" +
            bannerBadge +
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
        : '<tr><td colspan="7" class="empty-cell">No TLS endpoint telemetry reported yet.</td></tr>';

    $("headers-tbody").innerHTML =
      hdrRows.length > 0
        ? hdrRows.join("")
        : '<tr><td colspan="8" class="empty-cell">No HTTP security header telemetry reported yet.</td></tr>';

    // Render sapper Perimeter Audit Job Queue
    const jobsTbody = $("jobs-tbody");
    if (state.jobs.length === 0) {
      jobsTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No perimeter audit jobs queued yet.</td></tr>';
    } else {
      jobsTbody.innerHTML = state.jobs
        .map(function (rec) {
          const jb = rec.job || {};
          const stClass =
            rec.status === "completed" ? "pill-ok" : rec.status === "leased" ? "pill-info" : "pill-warn";
          const checks = [jb.check_tls ? "TLS" : null, jb.check_http_headers ? "HTTP" : null, "TCP"]
            .filter(Boolean)
            .join(" + ");
          const triggerBadge = rec.triggered_by_task_id
            ? '<span class="pill pill-accent">Auto Re-Check (' + esc(rec.triggered_by_task_id) + ")</span>"
            : '<span class="pill pill-neutral">Operator / API</span>';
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
            '<td><span class="pill pill-neutral">' +
            esc(checks) +
            "</span></td>" +
            '<td><span class="pill ' +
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

  function buildSignCommand(f) {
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

  function renderRemediationView() {
    const filteredFindings = state.findings.filter(function (f) {
      if (state.findingFilter === "all") {
        return true;
      }
      return f.status === state.findingFilter;
    });

    const findingsTbody = $("findings-tbody");
    if (filteredFindings.length === 0) {
      findingsTbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">No ' +
        esc(state.findingFilter === "all" ? "" : state.findingFilter + " ") +
        "correlated findings recorded.</td></tr>";
    } else {
      findingsTbody.innerHTML = filteredFindings
        .map(function (f) {
          const sevClass =
            f.severity === "CRITICAL" || f.severity === "HIGH"
              ? "pill-danger"
              : f.severity === "MEDIUM"
              ? "pill-warn"
              : "pill-neutral";
          const stClass = f.status === "open" ? "pill-danger" : "pill-ok";
          const cmd = buildSignCommand(f);
          let actionCell = '<span class="pill pill-ok">Verified Resolved</span>';
          let cmdPreview = "";

          if (f.status === "open") {
            if (cmd) {
              cmdPreview = '<div class="cmd-snippet">' + esc(cmd) + "</div>";
              actionCell =
                '<button type="button" class="btn btn-secondary btn-mini copy-cmd-btn" data-cmd="' +
                esc(cmd) +
                '">Copy CLI Cmd</button>';
            } else {
              actionCell =
                '<span class="pill pill-neutral" title="Configure HostExposurePolicy mapping this target to a starfort agent_id">Map Host Policy First</span>';
            }
          }

          return (
            '<tr class="' +
            (f.status === "open" && f.category === "UNEXPECTED_EXPOSURE" ? "row-exposure" : "") +
            '">' +
            '<td><span class="pill ' +
            sevClass +
            '">' +
            esc(f.severity) +
            "</span></td>" +
            '<td><span class="pill ' +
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
            esc(f.agent_id ? f.agent_id + (f.hostname ? " · " + f.hostname : "") : "unmapped") +
            "</div></td>" +
            "<td><div>" +
            esc(f.description) +
            "</div>" +
            cmdPreview +
            "</td>" +
            "<td>" +
            actionCell +
            "</td></tr>"
          );
        })
        .join("");
    }

    const jobsByTask = {};
    state.jobs.forEach(function (j) {
      if (j.triggered_by_task_id) {
        jobsByTask[j.triggered_by_task_id] = j;
      }
    });

    const tasksTbody = $("tasks-tbody");
    if (state.tasks.length === 0) {
      tasksTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No signed remediation tasks submitted yet.</td></tr>';
    } else {
      tasksTbody.innerHTML = state.tasks
        .map(function (rec) {
          const tk = rec.task || {};
          const sigShort = tk.signature ? tk.signature.slice(0, 16) + "…" : "-";
          const paramsStr = JSON.stringify(tk.parameters || {});

          let stClass = "pill-info";
          if (rec.status === "succeeded") {
            stClass = "pill-ok";
          } else if (rec.status === "failed") {
            stClass = "pill-danger";
          } else if (rec.status === "queued") {
            stClass = "pill-warn";
          }

          const linkedJob = jobsByTask[tk.task_id];
          let recheckHTML = '<span class="muted">—</span>';
          if (linkedJob) {
            const jClass = linkedJob.status === "completed" ? "pill-ok" : "pill-info";
            recheckHTML =
              '<span class="pill ' +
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
            '<td><span class="pill pill-info">' +
            esc(tk.action) +
            "</span></td>" +
            '<td class="mono">' +
            esc(paramsStr) +
            "</td>" +
            '<td class="mono" title="Nonce: ' +
            esc(tk.nonce || "") +
            " · Sig: " +
            esc(tk.signature || "") +
            '">' +
            esc(sigShort) +
            "</td>" +
            '<td><span class="pill ' +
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

  function renderInventoryView() {
    const sel = $("inventory-host-select");
    const summaryEl = $("inventory-host-summary");
    const sockTbody = $("inv-sockets-tbody");
    const pkgTbody = $("inv-packages-tbody");

    if (state.inventories.length === 0) {
      sel.innerHTML = '<option value="">No starfort inventory yet</option>';
      summaryEl.innerHTML = "";
      sockTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No host inventory snapshots received yet.</td></tr>';
      pkgTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No package or service telemetry available.</td></tr>';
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
        return '<option value="' + esc(i.agent_id) + '"' + selected + ">" + esc(i.agent_id + " (" + i.hostname + ")") + "</option>";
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
      '<div class="mini-stat"><span class="mini-stat-label">Hostname &amp; Agent</span><strong>' +
      esc(inv.hostname) +
      '</strong><span class="muted">' +
      esc(inv.agent_id) +
      "</span></div>" +
      '<div class="mini-stat"><span class="mini-stat-label">OS Distribution</span><strong>' +
      esc((os.distribution || os.family || "linux") + " " + (os.version || "")) +
      '</strong><span class="muted">Arch: ' +
      esc(os.architecture || "-") +
      "</span></div>" +
      '<div class="mini-stat"><span class="mini-stat-label">Kernel Release</span><strong>' +
      esc(os.kernel_version || "-") +
      '</strong><span class="muted">Collected ' +
      esc(fmtRelativeAge(inv.collected_at)) +
      "</span></div>" +
      '<div class="mini-stat"><span class="mini-stat-label">Software &amp; Units</span><strong>' +
      esc(packages.length) +
      ' pkgs</strong><span class="muted">' +
      esc(units.length) +
      " systemd · " +
      esc(containers.length) +
      " containers</span></div>";

    const q = state.inventoryQuery.toLowerCase();

    const filteredSockets = sockets.filter(function (s) {
      if (!q) {
        return true;
      }
      return (
        String(s.port).indexOf(q) !== -1 ||
        String(s.local_address || "").toLowerCase().indexOf(q) !== -1 ||
        String(s.process_name || "").toLowerCase().indexOf(q) !== -1 ||
        String(s.protocol || "").toLowerCase().indexOf(q) !== -1
      );
    });

    sockTbody.innerHTML =
      filteredSockets.length === 0
        ? '<tr><td colspan="5" class="empty-cell">No listening sockets match filter.</td></tr>'
        : filteredSockets
            .map(function (s) {
              const loop = isLoopbackAddr(s.local_address);
              const wild = s.local_address === "0.0.0.0" || s.local_address === "::";
              const scopeBadge = loop
                ? '<span class="pill pill-neutral">Loopback</span>'
                : wild
                ? '<span class="pill pill-warn">Wildcard (All IFs)</span>'
                : '<span class="pill pill-info">Interface Bound</span>';
              return (
                "<tr>" +
                '<td><span class="pill pill-info">' +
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

    const combinedItems = [];
    units.forEach(function (u) {
      combinedItems.push({
        name: u.name,
        version: u.active_state,
        arch: u.sub_state || u.load_state || "-",
        source: "systemd",
      });
    });
    containers.forEach(function (c) {
      combinedItems.push({
        name: c.name + " (" + c.image + ")",
        version: c.state,
        arch: c.id.slice(0, 12),
        source: c.runtime || "container",
      });
    });
    packages.forEach(function (p) {
      combinedItems.push({
        name: p.name,
        version: p.version,
        arch: p.architecture || "-",
        source: p.manager || "pkg",
      });
    });

    const filteredItems = combinedItems
      .filter(function (it) {
        if (!q) {
          return true;
        }
        return (
          String(it.name || "").toLowerCase().indexOf(q) !== -1 ||
          String(it.version || "").toLowerCase().indexOf(q) !== -1 ||
          String(it.source || "").toLowerCase().indexOf(q) !== -1
        );
      })
      .slice(0, 250);

    pkgTbody.innerHTML =
      filteredItems.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No packages, services, or containers recorded (or matching filter).</td></tr>'
        : filteredItems
            .map(function (it) {
              return (
                "<tr>" +
                '<td class="mono"><strong>' +
                esc(it.name) +
                "</strong></td>" +
                '<td class="mono">' +
                esc(it.version) +
                "</td>" +
                '<td class="mono">' +
                esc(it.arch) +
                "</td>" +
                '<td><span class="pill pill-neutral">' +
                esc(it.source) +
                "</span></td></tr>"
              );
            })
            .join("");
  }

  function renderPKIView() {
    const tbody = $("revocations-tbody");
    if (state.revocations.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-cell">Zero revoked X.509 certificate serials on record.</td></tr>';
      return;
    }
    tbody.innerHTML = state.revocations
      .map(function (r) {
        return (
          "<tr>" +
          '<td class="mono"><strong>' +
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

  function switchTab(target) {
    document.querySelectorAll(".tab").forEach(function (b) {
      const active = b.getAttribute("data-tab") === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["topology", "posture", "remediation", "inventory", "pki"].forEach(function (v) {
      $("view-" + v).classList.toggle("hidden", v !== target);
    });
  }

  function openOnlyDrawer(panelId) {
    ["job-form-panel", "policy-form-panel", "task-form-panel"].forEach(function (id) {
      if (id === panelId) {
        $(id).classList.toggle("hidden");
      } else {
        $(id).classList.add("hidden");
      }
    });
  }

  function copyCommandToClipboard(cmd) {
    if (!cmd) {
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(cmd).then(
        function () {
          showNotice("Copied offline vauban-ctl command to clipboard.");
        },
        function () {
          window.prompt("Copy offline vauban-ctl command:", cmd);
        }
      );
    } else {
      window.prompt("Copy offline vauban-ctl command:", cmd);
    }
  }

  function setupEvents() {
    state.token = (window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "").trim();

    // Login modal events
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
        showAuthModal("Please enter a non-empty Admin Bearer Token.");
        return;
      }
      const btn = $("auth-submit-btn");
      btn.disabled = true;
      btn.textContent = "Verifying Token…";
      try {
        const ok = await refreshAll(candidate);
        if (ok) {
          $("auth-token-field").value = "";
          showNotice("Authenticated with Vauban Admin Control Plane.");
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Authenticate & Unlock Console";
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
      $("conn-badge").className = "pill pill-neutral";
      $("conn-badge").textContent = "Locked";
      renderAllViews();
      showAuthModal("");
    });

    $("refresh-btn").addEventListener("click", function () {
      refreshAll();
    });

    $("autorefresh-toggle").addEventListener("change", function (ev) {
      if (state.timerId) {
        window.clearInterval(state.timerId);
        state.timerId = null;
      }
      if (ev.target.checked) {
        state.timerId = window.setInterval(function () {
          if (state.authenticated) {
            refreshAll();
          }
        }, 8000);
      }
    });

    document.querySelectorAll(".tab").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    // Drawers
    $("toggle-job-form-btn").addEventListener("click", function () {
      openOnlyDrawer("job-form-panel");
    });
    $("toggle-policy-form-btn").addEventListener("click", function () {
      openOnlyDrawer("policy-form-panel");
    });
    $("toggle-task-form-btn").addEventListener("click", function () {
      openOnlyDrawer("task-form-panel");
    });
    document.querySelectorAll("[data-close-drawer]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        $(btn.getAttribute("data-close-drawer")).classList.add("hidden");
      });
    });

    // Topology port filter chips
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

    // Findings filter chips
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

    // Inventory host selector & search filter
    $("inventory-host-select").addEventListener("change", function (ev) {
      state.selectedInventoryAgent = ev.target.value;
      renderInventoryView();
    });
    $("inventory-pkg-filter").addEventListener("input", function (ev) {
      state.inventoryQuery = ev.target.value || "";
      renderInventoryView();
    });

    // Delegated actions inside topology matrix & findings
    document.body.addEventListener("click", async function (ev) {
      const copyBtn = ev.target.closest(".copy-cmd-btn");
      if (copyBtn) {
        copyCommandToClipboard(copyBtn.getAttribute("data-cmd") || "");
        return;
      }

      const editPolBtn = ev.target.closest(".edit-host-policy-btn");
      if (editPolBtn) {
        $("pol-agent").value = editPolBtn.getAttribute("data-agent") || "";
        $("pol-targets").value = editPolBtn.getAttribute("data-targets") || "";
        $("pol-ports").value = editPolBtn.getAttribute("data-ports") || "";
        $("policy-form-panel").classList.remove("hidden");
        $("job-form-panel").classList.add("hidden");
        $("task-form-panel").classList.add("hidden");
        $("pol-ports").focus();
        return;
      }

      const quickAuditBtn = ev.target.closest(".quick-audit-host-btn");
      if (quickAuditBtn) {
        const target = quickAuditBtn.getAttribute("data-target") || "";
        const ports = parsePortsCSV(quickAuditBtn.getAttribute("data-ports") || "80,443");
        if (!target || ports.length === 0) {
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
              check_tls: true,
              check_http_headers: true,
            },
          });
          showNotice("Dispatched perimeter audit " + jobId + " for " + target + ".");
          await refreshAll();
        } catch (err) {
          showError("Failed to dispatch audit: " + err.message);
        }
      }
    });

    // Form: Enqueue Perimeter Job
    $("enqueue-job-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const ports = parsePortsCSV($("job-ports").value);
        const jobId = "job-ui-" + Date.now();
        await apiFetch("/api/v1/admin/jobs", {
          method: "POST",
          body: {
            job_id: jobId,
            target_host: $("job-target").value.trim(),
            ports: ports,
            check_tls: $("job-tls").checked,
            check_http_headers: $("job-http").checked,
          },
        });
        $("job-form-panel").classList.add("hidden");
        showNotice("Enqueued perimeter audit job " + jobId + " for sapper.");
        await refreshAll();
      } catch (err) {
        showError("Failed to enqueue perimeter job: " + err.message);
      }
    });

    // Form: Upsert Host Exposure Policy
    $("upsert-policy-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const agentId = $("pol-agent").value.trim();
        await apiFetch("/api/v1/admin/policies", {
          method: "PUT",
          body: {
            agent_id: agentId,
            external_targets: parseStringsCSV($("pol-targets").value),
            intended_public_ports: parsePortsCSV($("pol-ports").value),
          },
        });
        $("policy-form-panel").classList.add("hidden");
        showNotice("Updated exposure policy for " + agentId + ".");
        await refreshAll();
      } catch (err) {
        showError("Failed to update policy: " + err.message);
      }
    });

    // Form: Submit Pre-Signed Task JSON
    $("submit-signed-task-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const raw = ($("signed-task-json").value || "").trim();
        const parsed = JSON.parse(raw);
        await apiFetch("/api/v1/admin/tasks", {
          method: "POST",
          body: parsed,
        });
        $("signed-task-json").value = "";
        $("task-form-panel").classList.add("hidden");
        switchTab("remediation");
        showNotice("Verified Ed25519 signature and queued task " + (parsed.task_id || "") + ".");
        await refreshAll();
      } catch (err) {
        showError("Signed task submission failed: " + err.message);
      }
    });

    // Form: Revoke Certificate Serial
    $("revoke-cert-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const serial = $("revoke-serial-input").value.trim();
        const reason = $("revoke-reason-input").value.trim();
        await apiFetch("/api/v1/admin/revocations", {
          method: "POST",
          body: {
            serial_hex: serial,
            reason: reason,
          },
        });
        $("revoke-serial-input").value = "";
        $("revoke-reason-input").value = "";
        showNotice("Revoked certificate serial " + serial + ".");
        await refreshAll();
      } catch (err) {
        showError("Certificate revocation failed: " + err.message);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupEvents();
    renderAllViews();
    refreshAll();
    state.timerId = window.setInterval(function () {
      if (state.authenticated) {
        refreshAll();
      }
    }, 8000);
  });
})();
