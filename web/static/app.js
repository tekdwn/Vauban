/* Vauban Control Plane — Zero-CDN Dark-Mode Operational Console */
(function () {
  "use strict";

  const TOKEN_STORAGE_KEY = "vauban_admin_bearer_token";

  const state = {
    agents: [],
    inventories: [],
    policies: [],
    jobs: [],
    reports: [],
    findings: [],
    tasks: [],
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

  function getToken() {
    return ($("admin-token-input").value || "").trim();
  }

  async function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    const tok = getToken();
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
      throw new Error(data.error || "HTTP " + resp.status + " on " + path);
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

  async function refreshAll() {
    try {
      const [agentsRes, invRes, polRes, jobsRes, repRes, findRes, tasksRes] = await Promise.all([
        apiFetch("/api/v1/admin/agents"),
        apiFetch("/api/v1/admin/inventories"),
        apiFetch("/api/v1/admin/policies"),
        apiFetch("/api/v1/admin/jobs"),
        apiFetch("/api/v1/admin/reports"),
        apiFetch("/api/v1/admin/findings"),
        apiFetch("/api/v1/admin/tasks"),
      ]);

      state.agents = agentsRes.agents || [];
      state.inventories = invRes.inventories || [];
      state.policies = polRes.policies || [];
      state.jobs = jobsRes.jobs || [];
      state.reports = repRes.reports || [];
      state.findings = findRes.findings || [];
      state.tasks = tasksRes.tasks || [];

      showError("");
      const badge = $("conn-badge");
      badge.className = "pill pill-ok";
      badge.textContent = "Live · " + new Date().toISOString().slice(11, 19) + " UTC";

      renderKPIs();
      renderTopologyView();
      renderPostureView();
      renderRemediationView();
    } catch (err) {
      const badge = $("conn-badge");
      badge.className = "pill pill-danger";
      badge.textContent = "API Error";
      showError("Control plane sync failed: " + err.message);
    }
  }

  function renderKPIs() {
    const starfortCount = state.agents.filter(function (a) {
      return a.role === "role:starfort";
    }).length;
    const sapperCount = state.agents.filter(function (a) {
      return a.role === "role:sapper";
    }).length;

    const openFindings = state.findings.filter(function (f) {
      return f.status === "open";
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

    $("kpi-agents").textContent = String(state.agents.length);
    $("kpi-agents-sub").textContent = starfortCount + " starfort · " + sapperCount + " sapper";
    $("kpi-exposures").textContent = String(exposures);
    $("kpi-drifts").textContent = String(drifts);
    $("kpi-tasks").textContent = String(state.tasks.length);
    $("kpi-tasks-sub").textContent = verifyJobs + " auto-verification jobs";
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
      const intendedSet = new Set((pol && pol.intended_public_ports) || []);
      const matchedReports = matchReportsForHost(inv, pol);
      matchedReports.forEach(function (r) {
        matchedReportTargets.add(String(r.target_host).toLowerCase());
      });

      const portMap = new Map();
      (inv.listening_sockets || []).forEach(function (sock) {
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
      if (sortedPorts.length === 0) {
        rowsHTML = '<tr><td colspan="5" class="empty-cell">No listening sockets or external probes recorded for this host.</td></tr>';
      } else {
        sortedPorts.forEach(function (port) {
          const entry = portMap.get(port);
          const allLoopback =
            entry.internal.length > 0 &&
            entry.internal.every(function (s) {
              return isLoopbackAddr(s.local_address);
            });

          const internalBadges = entry.internal.length
            ? entry.internal
                .map(function (s) {
                  const bindClass = isLoopbackAddr(s.local_address) ? "pill-neutral" : "pill-info";
                  const proc = s.process_name ? " (" + esc(s.process_name) + ")" : "";
                  return '<span class="pill ' + bindClass + '">' + esc(s.protocol) + " " + esc(s.local_address) + ":" + esc(s.port) + proc + "</span>";
                })
                .join(" ")
            : '<span class="muted">Not listening internally</span>';

          let extCell = '<span class="muted">Not audited yet</span>';
          if (entry.external) {
            if (entry.external.reachable) {
              extCell =
                '<span class="pill pill-danger">REACHABLE on ' +
                esc(entry.external.targetHost) +
                " (" +
                esc(entry.external.latencyMs || 0) +
                " ms)</span>";
            } else {
              extCell = '<span class="pill pill-neutral">Blocked / Closed (' + esc(entry.external.targetHost) + ")</span>";
            }
          }

          const isIntended = intendedSet.has(port);
          const isUnexpectedExposure = Boolean(entry.external && entry.external.reachable && !isIntended);

          let verdictBadge = '<span class="pill pill-neutral">Unverified</span>';
          if (isUnexpectedExposure) {
            verdictBadge = '<span class="pill pill-danger">UNEXPECTED EXPOSURE</span>';
          } else if (entry.external && entry.external.reachable && isIntended) {
            verdictBadge = '<span class="pill pill-ok">Intended Public</span>';
          } else if (allLoopback) {
            verdictBadge = '<span class="pill pill-neutral">Loopback Bound (127.0.0.1 / ::1)</span>';
          } else if (entry.external && !entry.external.reachable) {
            verdictBadge = '<span class="pill pill-info">Firewall Filtered</span>';
          }

          rowsHTML +=
            '<tr class="' +
            (isUnexpectedExposure ? "row-exposure" : "") +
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
            verdictBadge +
            "</td>" +
            "</tr>";
        });
      }

      const extTargetsStr =
        pol && pol.external_targets && pol.external_targets.length ? pol.external_targets.join(", ") : inv.hostname;
      const osDesc = inv.os ? [inv.os.distribution || inv.os.family, inv.os.version, inv.os.architecture].filter(Boolean).join(" ") : "";

      cardsHTML.push(
        '<div class="card">' +
          '<div class="host-card-header">' +
          '<div class="host-title">' +
          '<span class="pill pill-info">starfort</span>' +
          "<h3>" +
          esc(inv.agent_id) +
          "</h3>" +
          '<span class="host-meta">' +
          esc(inv.hostname) +
          (osDesc ? " · " + esc(osDesc) : "") +
          "</span>" +
          "</div>" +
          '<div class="host-meta">External Mapping: <code>' +
          esc(extTargetsStr) +
          "</code></div>" +
          "</div>" +
          '<div class="table-wrap"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Internal Bind (starfort)</th><th>Server Policy</th><th>External Probe (sapper)</th><th>Posture Verdict</th></tr></thead>" +
          "<tbody>" +
          rowsHTML +
          "</tbody></table></div></div>"
      );
    });

    // Also render standalone sapper perimeter reports that have no matching starfort inventory yet.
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
        : '<div class="card"><p class="muted">No host inventories or perimeter audit reports received yet.</p></div>';

    // Render connected mTLS fleet table.
    const agentsTbody = $("agents-tbody");
    if (state.agents.length === 0) {
      agentsTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No mTLS agents have checked in yet.</td></tr>';
    } else {
      agentsTbody.innerHTML = state.agents
        .map(function (a) {
          const roleClass = a.role === "role:starfort" ? "pill-info" : "pill-warn";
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
            esc((a.last_seen_at || "").replace("T", " ").slice(0, 19)) +
            "</td></tr>"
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

    state.reports.forEach(function (rep) {
      const txtBadge = rep.ownership_verified
        ? '<span class="pill pill-ok">_vauban-verify OK</span>'
        : '<span class="pill pill-neutral">Raw IP / Unverified</span>';

      (rep.tls_findings || []).forEach(function (tf) {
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

        let expBadge = "";
        if (tf.expired || days <= 0) {
          expBadge = '<span class="pill pill-danger">EXPIRED (' + esc(days) + "d)</span>";
        } else if (days <= 14) {
          expBadge = '<span class="pill pill-danger">' + esc(days) + " days left (&le;14d!)</span>";
        } else {
          expBadge = '<span class="pill pill-ok">' + esc(days) + " days remaining</span>";
        }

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
            '<td class="mono">' +
            esc(hf.status_code) +
            "</td>" +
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

    $("tls-tbody").innerHTML =
      tlsRows.length > 0
        ? tlsRows.join("")
        : '<tr><td colspan="6" class="empty-cell">No TLS endpoint telemetry reported yet.</td></tr>';

    $("headers-tbody").innerHTML =
      hdrRows.length > 0
        ? hdrRows.join("")
        : '<tr><td colspan="8" class="empty-cell">No HTTP security header telemetry reported yet.</td></tr>';
  }

  const SAFE_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;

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
    const findingsTbody = $("findings-tbody");
    if (state.findings.length === 0) {
      findingsTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Zero correlated findings recorded.</td></tr>';
    } else {
      findingsTbody.innerHTML = state.findings
        .map(function (f, idx) {
          const sevClass =
            f.severity === "CRITICAL" || f.severity === "HIGH"
              ? "pill-danger"
              : f.severity === "MEDIUM"
              ? "pill-warn"
              : "pill-neutral";
          const stClass = f.status === "open" ? "pill-danger" : "pill-ok";
          const cmd = buildSignCommand(f);
          let actionCell = '<span class="pill pill-ok">Verified Resolved</span>';
          if (f.status === "open") {
            actionCell = cmd
              ? '<button type="button" class="btn btn-secondary btn-mini copy-cmd-btn" data-cmd="' +
                esc(cmd) +
                '" data-idx="' +
                idx +
                '">Copy vauban-ctl Sign Cmd</button>'
              : '<span class="pill pill-neutral" title="Configure HostExposurePolicy mapping this target to a starfort agent_id">Map Host Policy First</span>';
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
            '<td class="mono">' +
            esc(f.category) +
            "</td>" +
            '<td class="mono">' +
            esc(f.target_host) +
            ":" +
            esc(f.port) +
            (f.agent_id ? " (" + esc(f.agent_id) + ")" : "") +
            "</td>" +
            "<td>" +
            esc(f.description) +
            "</td>" +
            "<td>" +
            actionCell +
            "</td></tr>"
          );
        })
        .join("");
    }

    // Index auto-verification sapper jobs by triggered_by_task_id.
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
          const sigShort = tk.signature ? tk.signature.slice(0, 14) + "…" : "-";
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
            '<td class="mono" title="' +
            esc(tk.signature || "") +
            '">' +
            esc(sigShort) +
            "</td>" +
            '<td><span class="pill ' +
            stClass +
            '" title="' +
            esc(rec.result_detail || "") +
            '">' +
            esc(rec.status) +
            "</span>" +
            (rec.result_detail ? ' <span class="muted">' + esc(rec.result_detail) + "</span>" : "") +
            "</td>" +
            "<td>" +
            recheckHTML +
            "</td></tr>"
          );
        })
        .join("");
    }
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

  function setupEvents() {
    const savedToken = window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
    $("admin-token-input").value = savedToken;
    $("admin-token-input").addEventListener("change", function () {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, getToken());
      refreshAll();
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
        state.timerId = window.setInterval(refreshAll, 10000);
      }
    });

    document.querySelectorAll(".tab").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const target = btn.getAttribute("data-tab");
        document.querySelectorAll(".tab").forEach(function (b) {
          const active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        ["topology", "posture", "remediation"].forEach(function (v) {
          $("view-" + v).classList.toggle("hidden", v !== target);
        });
      });
    });

    $("toggle-job-form-btn").addEventListener("click", function () {
      $("job-form-panel").classList.toggle("hidden");
      $("policy-form-panel").classList.add("hidden");
    });

    $("toggle-policy-form-btn").addEventListener("click", function () {
      $("policy-form-panel").classList.toggle("hidden");
      $("job-form-panel").classList.add("hidden");
    });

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

    $("findings-tbody").addEventListener("click", function (ev) {
      const btn = ev.target.closest(".copy-cmd-btn");
      if (!btn) {
        return;
      }
      const cmd = btn.getAttribute("data-cmd") || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(cmd).then(function () {
          showNotice("Copied offline signing command to clipboard: " + cmd);
        });
      } else {
        showNotice("Run locally: " + cmd);
      }
    });

    state.timerId = window.setInterval(refreshAll, 10000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupEvents();
    refreshAll();
  });
})();
