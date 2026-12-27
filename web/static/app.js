/* Vauban — Air-Gapped Embedded Supervision Console (Strict CSP, Zero-CDN) */
(function () {
  "use strict";

  const TOKEN_STORAGE_KEY = "vauban_admin_bearer_token";
  const SAFE_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;
  const SAFE_UNIT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,120}(\.service|\.socket|\.timer)?$/;
  const SAFE_PKG_VER_RE = /^[a-zA-Z0-9][a-zA-Z0-9.+:~_-]{0,63}$/;
  const SAFE_CIDR_RE = /^[0-9a-fA-F:.]+\/[0-9]{1,3}$/;
  const SAFE_KEYPATH_RE = /^[a-zA-Z0-9._/-]{1,128}$/;

  const SVG_VIEW_W = 1200;
  const SVG_VIEW_H = 620;

  const ICONS = {
    check:
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
    cross:
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
    dash:
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><line x1="6" y1="12" x2="18" y2="12"/></svg>',
    alert:
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.95" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/></svg>',
    shieldOk:
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>',
    lock:
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    server:
      '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/></svg>',
    radar:
      '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18.2 5.8"/></svg>',
    bastion:
      '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.5 14.8 5.3 18.8 5.3 18.8 9.2 21.5 12 18.8 14.8 18.8 18.8 14.8 18.8 12 21.5 9.2 18.8 5.3 18.8 5.3 14.8 2.5 12 5.3 9.2 5.3 5.3 9.2 5.3Z"/><circle cx="12" cy="12" r="2.6"/></svg>',
    copy:
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    terminal:
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    cpu:
      '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="2" x2="9" y2="5"/><line x1="15" y1="2" x2="15" y2="5"/><line x1="9" y1="19" x2="9" y2="22"/><line x1="15" y1="19" x2="15" y2="22"/><line x1="2" y1="9" x2="5" y2="9"/><line x1="2" y1="15" x2="5" y2="15"/><line x1="19" y1="9" x2="22" y2="9"/><line x1="19" y1="15" x2="22" y2="15"/></svg>',
    box:
      '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><polyline points="3.3 7 12 12 20.7 7"/><line x1="12" y1="22" x2="12" y2="12"/></svg>',
    firewall:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><line x1="8.5" y1="12" x2="15.5" y2="12"/></svg>',
    clockCert:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
    unlockWarn:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.5-1.8"/><line x1="12" y1="15" x2="12" y2="17"/></svg>',
    headerAlert:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="12" x2="12" y2="15"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>',
    reload:
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>',
    diff:
      '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="12" r="5"/><circle cx="15" cy="12" r="5"/></svg>',
    insideSm:
      '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/></svg>',
    outsideSm:
      '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12 18 6"/></svg>',
    unmappedSm:
      '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="3 2" aria-hidden="true"><circle cx="12" cy="12" r="9"/></svg>',
    stepChevron:
      '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 6 15 12 9 18"/></svg>',
    bolt:
      '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h8l-1 8 10-12h-8l1-8Z"/></svg>',
  };

  const state = {
    token: "",
    authenticated: false,
    controlMode: "offline",
    canDispatch: false,
    pendingSSHBlock: null,
    activeTab: "topology",
    topoMode: "map",
    invTab: "sockets",
    agents: [],
    inventories: [],
    policies: [],
    jobs: [],
    reports: [],
    findings: [],
    tasks: [],
    revocations: [],
    portFilter: "all",
    topologySearch: "",
    findingFilter: "open",
    selectedInventoryAgent: "",
    inventoryQuery: "",
    activeSheet: "",
    selectedNodeId: "",
    nodePositions: {},
    mapTransform: { x: 0, y: 0, scale: 1 },
    lastLayoutSignature: "",
    currentGraph: null,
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

  function trunc(str, maxLen) {
    const s = String(str || "");
    if (s.length <= maxLen) {
      return s;
    }
    return s.slice(0, Math.max(1, maxLen - 1)) + "…";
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

  function isAgentOnline(lastSeenIso) {
    if (!lastSeenIso) {
      return false;
    }
    const ts = new Date(lastSeenIso).getTime();
    if (Number.isNaN(ts)) {
      return false;
    }
    return (Date.now() - ts) / 1000 <= 60;
  }

  function isLoopbackAddr(addr) {
    return addr === "127.0.0.1" || addr === "::1" || (addr && addr.indexOf("127.") === 0);
  }

  function getHostCapabilities(agentId) {
    if (!agentId) {
      return null;
    }
    const inv = state.inventories.find(function (i) {
      return i.agent_id === agentId;
    });
    if (!inv || !inv.remediation || typeof inv.remediation !== "object") {
      return null;
    }
    const rem = inv.remediation;
    return {
      read_only: Boolean(rem.read_only),
      allowed_services: Array.isArray(rem.allowed_services) ? rem.allowed_services : [],
      allowed_packages: Array.isArray(rem.allowed_packages) ? rem.allowed_packages : [],
      allowed_firewall_ports: Array.isArray(rem.allowed_firewall_ports)
        ? rem.allowed_firewall_ports.map(function (p) {
            return Number(p);
          })
        : [],
      firewall_backend: rem.firewall_backend || "",
      package_manager: rem.package_manager || "",
    };
  }

  function getPreferredServiceUnit(agentId) {
    const caps = getHostCapabilities(agentId);
    if (caps && caps.allowed_services.length > 0 && SAFE_UNIT_RE.test(caps.allowed_services[0])) {
      return caps.allowed_services[0];
    }
    return "nginx.service";
  }

  function allowPolicyButtonHTML(agentId, port, hostLabel, fallbackTarget) {
    return (
      '<button type="button" class="btn btn-secondary btn-compact allow-policy-btn" data-agent="' +
      esc(agentId) +
      '" data-port="' +
      esc(port) +
      '" data-host="' +
      esc(hostLabel || agentId) +
      '" data-target="' +
      esc(fallbackTarget || "") +
      '" title="Mark TCP port ' +
      esc(port) +
      " intended public on " +
      esc(hostLabel || agentId) +
      '">' +
      ICONS.shieldOk +
      "<span>Allow in policy</span></button>"
    );
  }

  function exposureRemediationButtonsHTML(agentId, portNum, hostLabel, fallbackTarget, signCmd, includeBuilderFallback) {
    const caps = getHostCapabilities(agentId);
    const port = Number(portNum);
    const inAllowlist = Boolean(
      caps && !caps.read_only && caps.allowed_firewall_ports.indexOf(port) !== -1
    );
    const parts = [];

    if (state.canDispatch && inAllowlist) {
      parts.push(
        '<button type="button" class="btn btn-primary btn-compact dispatch-block-port-btn" data-agent="' +
          esc(agentId) +
          '" data-port="' +
          esc(port) +
          '" data-host="' +
          esc(hostLabel || agentId) +
          '" title="Sign and queue inbound TCP/' +
          esc(port) +
          " deny order for " +
          esc(agentId) +
          '">' +
          ICONS.firewall +
          "<span>Block port now</span></button>"
      );
    } else if (caps && caps.read_only) {
      parts.push(
        '<span class="status-chip status-neutral" title="Start starfort with -read-only=false to allow fixes">Host is read-only</span>'
      );
    } else if (caps && !caps.read_only && !inAllowlist) {
      parts.push(
        '<span class="status-chip status-warn" title="Add port to allowlist in /etc/vauban/starfort.json">Not in host allowlist</span>'
      );
    } else if (includeBuilderFallback) {
      parts.push(
        '<button type="button" class="btn btn-secondary btn-compact open-builder-btn" data-agent="' +
          esc(agentId) +
          '" data-port="' +
          esc(port) +
          '" data-action="ACTION_APPLY_FIREWALL_RULE" title="Open pre-filled firewall block order">' +
          ICONS.firewall +
          "<span>Block port</span></button>"
      );
    }

    parts.push(allowPolicyButtonHTML(agentId, port, hostLabel, fallbackTarget));

    if (!state.canDispatch && signCmd) {
      parts.push(
        '<button type="button" class="icon-btn copy-cmd-btn" data-cmd="' +
          esc(signCmd) +
          '" title="Copy vauban-ctl sign command" aria-label="Copy command">' +
          ICONS.copy +
          "</button>"
      );
    }

    return parts.join("");
  }

  function reloadRemediationButtonsHTML(agentId, portNum, hostLabel, signCmd) {
    const caps = getHostCapabilities(agentId);
    const firstUnit =
      caps && !caps.read_only && caps.allowed_services.length > 0 ? caps.allowed_services[0] : "";
    const parts = [];

    if (state.canDispatch && firstUnit && SAFE_UNIT_RE.test(firstUnit)) {
      parts.push(
        '<button type="button" class="btn btn-primary btn-compact dispatch-reload-unit-btn" data-agent="' +
          esc(agentId) +
          '" data-unit="' +
          esc(firstUnit) +
          '" data-host="' +
          esc(hostLabel || agentId) +
          '" title="Sign and queue ACTION_RELOAD_SERVICE for ' +
          esc(firstUnit) +
          " on " +
          esc(agentId) +
          '">' +
          ICONS.reload +
          "<span>Reload " +
          esc(trunc(firstUnit, 22)) +
          "</span></button>"
      );
    } else if (caps && caps.read_only) {
      parts.push(
        '<span class="status-chip status-neutral" title="Start starfort with -read-only=false to allow fixes">Host is read-only</span>'
      );
    } else {
      parts.push(
        '<button type="button" class="btn btn-secondary btn-compact open-builder-btn" data-agent="' +
          esc(agentId) +
          '" data-port="' +
          esc(portNum || "") +
          '" data-unit="' +
          esc(getPreferredServiceUnit(agentId)) +
          '" data-action="ACTION_RELOAD_SERVICE" title="Open service reload builder">' +
          ICONS.reload +
          "<span>Sign reload</span></button>"
      );
    }

    if (!state.canDispatch && signCmd) {
      parts.push(
        '<button type="button" class="icon-btn copy-cmd-btn" data-cmd="' +
          esc(signCmd) +
          '" title="Copy vauban-ctl sign command" aria-label="Copy command">' +
          ICONS.copy +
          "</button>"
      );
    }

    return parts.join("");
  }

  function renderControlModeUI() {
    const badge = $("control-mode-badge");
    const iconEl = $("control-mode-icon");
    const textEl = $("control-mode-text");
    if (badge && iconEl && textEl) {
      if (state.canDispatch) {
        badge.className = "mode-pill mode-pill-active";
        badge.setAttribute(
          "title",
          "Server signs typed orders; starfort pulls & executes locally allowlisted actions"
        );
        iconEl.innerHTML = ICONS.bolt;
        textEl.textContent = "Active control";
      } else {
        badge.className = "mode-pill mode-pill-offline";
        badge.setAttribute("title", "Air-gapped mode: sign tasks locally with vauban-ctl");
        iconEl.innerHTML = ICONS.lock;
        textEl.textContent = "Offline signing";
      }
    }

    const bldTitle = $("sign-builder-title");
    const bldChip = $("sign-builder-mode-chip");
    const dispatchBtn = $("bld-dispatch-btn");
    const copyBtn = $("bld-copy-btn");
    const copyLabel = $("bld-copy-label");
    const pasteBtn = $("bld-paste-json-btn");
    const offlineOpts = $("bld-offline-opts");

    if (bldTitle) {
      bldTitle.textContent = state.canDispatch ? "Action dispatcher" : "Offline sign builder";
    }
    if (bldChip) {
      if (state.canDispatch) {
        bldChip.className = "status-chip status-ok";
        bldChip.textContent = "Active pull dispatch";
        bldChip.setAttribute(
          "title",
          "Server signs typed orders; starfort pulls & executes locally allowlisted actions"
        );
      } else {
        bldChip.className = "status-chip status-neutral";
        bldChip.textContent = "Key stays offline";
        bldChip.setAttribute(
          "title",
          "Private Ed25519 signing keys stay strictly on your offline workstation"
        );
      }
    }
    if (dispatchBtn) {
      dispatchBtn.classList.toggle("hidden", !state.canDispatch);
    }
    if (copyBtn) {
      copyBtn.className = state.canDispatch ? "btn btn-secondary" : "btn btn-primary";
    }
    if (copyLabel) {
      copyLabel.textContent = state.canDispatch ? "Copy CLI command" : "Copy command";
    }
    if (pasteBtn) {
      pasteBtn.className = state.canDispatch ? "btn btn-ghost" : "btn btn-secondary";
    }
    if (offlineOpts) {
      offlineOpts.classList.toggle("hidden", state.canDispatch);
    }
  }

  function sourceTagHTML(kind) {
    if (kind === "inside") {
      return (
        '<span class="src-tag src-inside" title="Internal host telemetry reported by starfort">' +
        ICONS.insideSm +
        "<span>Inside · starfort</span></span>"
      );
    }
    if (kind === "outside") {
      return (
        '<span class="src-tag src-outside" title="External perimeter telemetry probed by sapper">' +
        ICONS.outsideSm +
        "<span>Outside · sapper</span></span>"
      );
    }
    return (
      '<span class="src-tag src-diff" title="Correlated inside (starfort) and outside (sapper) telemetry">' +
      ICONS.diff +
      "<span>Inside + Outside</span></span>"
    );
  }

  function resolveMachineAttribution(agentId, hostnameHint, targetHost) {
    let resolvedAgent = agentId || "";
    let resolvedHost = hostnameHint || "";

    if (!resolvedAgent && targetHost) {
      const lowerTarget = String(targetHost).toLowerCase();
      const pol = state.policies.find(function (p) {
        return (p.external_targets || []).some(function (t) {
          return String(t).toLowerCase() === lowerTarget;
        });
      });
      if (pol) {
        resolvedAgent = pol.agent_id;
      } else {
        const invMatch = state.inventories.find(function (i) {
          return i.hostname && String(i.hostname).toLowerCase() === lowerTarget;
        });
        if (invMatch) {
          resolvedAgent = invMatch.agent_id;
          resolvedHost = invMatch.hostname;
        }
      }
    }

    if (resolvedAgent && !resolvedHost) {
      const inv = state.inventories.find(function (i) {
        return i.agent_id === resolvedAgent;
      });
      const ag = state.agents.find(function (a) {
        return a.agent_id === resolvedAgent;
      });
      resolvedHost = (inv && inv.hostname) || (ag && ag.hostname) || resolvedAgent;
    }

    return {
      mapped: Boolean(resolvedAgent),
      agentId: resolvedAgent,
      hostname: resolvedHost,
    };
  }

  function machinePillHTML(attr, endpointLabel) {
    if (attr && attr.mapped) {
      const sub =
        attr.hostname !== attr.agentId
          ? attr.agentId + (endpointLabel ? " · " + endpointLabel : "")
          : endpointLabel || "Supervised by starfort";
      return (
        '<div class="machine-attr">' +
        '<span class="machine-pill" title="Supervised machine ' +
        esc(attr.hostname + " (" + attr.agentId + ")") +
        '">' +
        ICONS.insideSm +
        "<span>" +
        esc(attr.hostname) +
        "</span></span>" +
        '<span class="machine-meta mono">' +
        esc(sub) +
        "</span></div>"
      );
    }
    return (
      '<div class="machine-attr">' +
      '<span class="machine-pill machine-pill-unmapped" title="External target not yet mapped to a starfort host in Exposure policy">' +
      ICONS.unmappedSm +
      "<span>Unmapped target</span></span>" +
      (endpointLabel ? '<span class="machine-meta mono">' + esc(endpointLabel) + "</span>" : "") +
      "</div>"
    );
  }

  function describeFinding(f) {
    const rule = String((f && f.rule) || "").toLowerCase();
    const cat = String((f && f.category) || "");
    const rawMeta = [cat, f && f.rule].filter(Boolean).join(" · ");

    if (cat === "UNEXPECTED_EXPOSURE" || rule === "unintended_public_port") {
      return {
        title: "Exposed Port",
        icon: ICONS.firewall,
        toneClass: "metric-icon-danger",
        source: f && f.agent_id ? "diff" : "outside",
        directFix: true,
        rawMeta: rawMeta,
        summary: "TCP :" + (f.port || "") + " reachable from outside policy",
      };
    }
    if (rule === "tls_cert_expiry") {
      return {
        title: "Expiring Certificate",
        icon: ICONS.clockCert,
        toneClass: "metric-icon-danger",
        source: "outside",
        directFix: false,
        rawMeta: rawMeta,
        summary: trunc(f.description || "TLS certificate within 14-day expiry window", 72),
      };
    }
    if (rule === "tls_protocol") {
      return {
        title: "Untrusted / Weak TLS",
        icon: ICONS.unlockWarn,
        toneClass: "metric-icon-warn",
        source: "outside",
        directFix: false,
        rawMeta: rawMeta,
        summary: trunc(f.description || "Weak TLS protocol or unverified certificate chain", 72),
      };
    }
    if (rule === "http_security_headers") {
      return {
        title: "Missing HTTP Headers",
        icon: ICONS.headerAlert,
        toneClass: "metric-icon-warn",
        source: "outside",
        directFix: false,
        rawMeta: rawMeta,
        summary: trunc(f.description || "Baseline HTTP security headers missing", 76),
      };
    }
    return {
      title: "Configuration Drift",
      icon: ICONS.unlockWarn,
      toneClass: "metric-icon-warn",
      source: "outside",
      directFix: false,
      rawMeta: rawMeta,
      summary: trunc((f && (f.title || f.description)) || "Perimeter posture drift", 72),
    };
  }

  function describeCompiledAction(action, params) {
    if (action === "ACTION_APPLY_FIREWALL_RULE") {
      const allow = params && params.apply_firewall_rule && params.apply_firewall_rule.decision === "allow";
      return {
        label: allow ? "Allow port" : "Block port",
        icon: ICONS.firewall,
        chipClass: allow ? "status-cyan" : "status-danger",
      };
    }
    if (action === "ACTION_RELOAD_SERVICE") {
      return {
        label: "Reload service",
        icon: ICONS.reload,
        chipClass: "status-cyan",
      };
    }
    if (action === "ACTION_UPDATE_PACKAGE") {
      return {
        label: "Update package",
        icon: ICONS.box,
        chipClass: "status-ok",
      };
    }
    return {
      label: String(action || "Task"),
      icon: ICONS.terminal,
      chipClass: "status-neutral",
    };
  }

  function remediationFlowHTML(directFix, isMapped) {
    if (!isMapped) {
      return (
        '<div class="rem-flow">' +
        '<span class="status-chip status-neutral">Unmapped target</span>' +
        '<span class="issue-detail">Map host policy to target a starfort machine</span>' +
        "</div>"
      );
    }
    if (directFix) {
      return (
        '<div class="rem-flow">' +
        '<span class="rem-mode-tag rem-mode-direct" title="starfort applies the host firewall rule directly">Direct starfort fix</span>' +
        '<div class="rem-steps">' +
        '<span class="rem-step">Block port (iptables/ufw)</span>' +
        '<span class="rem-step-sep">' +
        ICONS.stepChevron +
        "</span>" +
        '<span class="rem-step">Sapper verifies</span>' +
        "</div></div>"
      );
    }
    return (
      '<div class="rem-flow">' +
      '<span class="rem-mode-tag rem-mode-hybrid" title="starfort does not edit TLS or HTTP config files; fix host config first, then sign a service reload">Host fix + starfort reload</span>' +
      '<div class="rem-steps">' +
      '<span class="rem-step">1. Fix cert/config on host</span>' +
      '<span class="rem-step-sep">' +
      ICONS.stepChevron +
      "</span>" +
      '<span class="rem-step">2. Sign service reload</span>' +
      '<span class="rem-step-sep">' +
      ICONS.stepChevron +
      "</span>" +
      '<span class="rem-step">3. Sapper verifies</span>' +
      "</div></div>"
    );
  }

  function pushToast(message, tone) {
    const stack = $("toast-stack");
    if (!stack || !message) {
      return;
    }
    const isErr = tone === "error";
    const el = document.createElement("div");
    el.className = "toast " + (isErr ? "toast-error" : "toast-ok");
    el.innerHTML =
      '<span class="toast-icon">' +
      (isErr ? ICONS.alert : ICONS.check) +
      "</span>" +
      "<span>" +
      esc(message) +
      "</span>";
    stack.appendChild(el);
    window.setTimeout(function () {
      if (el.parentNode) {
        el.parentNode.removeChild(el);
      }
    }, 4200);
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
    window.setTimeout(function () {
      const inp = $("auth-token-field");
      if (inp) {
        inp.focus();
      }
    }, 30);
  }

  function hideAuthModal() {
    $("auth-modal").classList.add("hidden");
    $("auth-modal-error").textContent = "";
    $("auth-modal-error").classList.add("hidden");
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
      const err = new Error(data.error || "Request failed (" + resp.status + ")");
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function refreshAll(overrideToken, notifyToast) {
    const candidateToken = overrideToken !== undefined ? overrideToken : state.token;
    if (!candidateToken) {
      renderAllViews();
      showAuthModal("");
      return false;
    }

    try {
      const [statusRes, agentsRes, invRes, polRes, jobsRes, repRes, findRes, tasksRes, revRes] = await Promise.all([
        apiFetch("/api/v1/admin/status", { overrideToken: candidateToken }).catch(function () {
          return { control_mode: "offline", can_dispatch_remediations: false };
        }),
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

      state.canDispatch = Boolean(statusRes && statusRes.can_dispatch_remediations === true);
      state.controlMode =
        state.canDispatch || (statusRes && statusRes.control_mode === "active") ? "active" : "offline";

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
      badge.className = "status-chip status-ok";
      $("conn-badge-text").textContent = "Live " + new Date().toISOString().slice(11, 19);

      syncAgentDatalist();
      renderAllViews();

      if (notifyToast) {
        pushToast("Synced control plane telemetry");
      }
      return true;
    } catch (err) {
      const badge = $("conn-badge");
      if (err.status === 401 || err.status === 403) {
        state.authenticated = false;
        badge.className = "status-chip status-warn";
        $("conn-badge-text").textContent = "Locked";
        renderAllViews();
        showAuthModal("Invalid bearer token");
        return false;
      }
      badge.className = "status-chip status-danger";
      $("conn-badge-text").textContent = "Sync error";
      showError("Sync failed: " + err.message);
      return false;
    }
  }

  function syncAgentDatalist() {
    const dl = $("starfort-agents-list");
    if (!dl) {
      return;
    }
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
    const arr = Array.from(ids).sort();
    dl.innerHTML = arr
      .map(function (id) {
        return '<option value="' + esc(id) + '"></option>';
      })
      .join("");

    const bldAgent = $("bld-agent");
    if (bldAgent && !bldAgent.value && arr.length > 0) {
      bldAgent.value = arr[0];
      const svcInput = $("bld-svc-unit");
      if (svcInput && (!svcInput.value || svcInput.value === "nginx.service")) {
        svcInput.value = getPreferredServiceUnit(arr[0]);
      }
      updateBuilderPreview();
    }
  }

  /* =========================================================================
   * Inside-Out Topology & Port Correlation Engine
   * ========================================================================= */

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
        if (
          s.local_address &&
          !isLoopbackAddr(s.local_address) &&
          s.local_address !== "0.0.0.0" &&
          s.local_address !== "::"
        ) {
          targets.add(String(s.local_address).toLowerCase());
        }
      });
    }
    return state.reports.filter(function (r) {
      return targets.has(String(r.target_host || "").toLowerCase());
    });
  }

  function hasPortDrift(port, hostAgentId, matchedReports) {
    const openDriftFinding = state.findings.some(function (f) {
      return (
        f.status === "open" &&
        f.category === "POSTURE_DRIFT" &&
        Number(f.port) === Number(port) &&
        (f.agent_id === hostAgentId ||
          matchedReports.some(function (r) {
            return String(r.target_host || "").toLowerCase() === String(f.target_host || "").toLowerCase();
          }))
      );
    });
    if (openDriftFinding) {
      return true;
    }

    for (let i = 0; i < matchedReports.length; i++) {
      const rep = matchedReports[i];
      const tf = (rep.tls_findings || []).find(function (t) {
        return Number(t.port) === Number(port);
      });
      if (tf) {
        const expDate = tf.expires_at ? new Date(tf.expires_at) : null;
        const days =
          typeof tf.days_until_expiry === "number" && tf.days_until_expiry !== 0
            ? tf.days_until_expiry
            : expDate
            ? Math.floor((expDate.getTime() - Date.now()) / 86400000)
            : 99;
        const strongProto = tf.protocol_version === "TLS 1.3" || tf.protocol_version === "TLS 1.2";
        if (!tf.verified_chain || tf.expired || days <= 14 || !strongProto) {
          return true;
        }
      }
      const hf = (rep.http_findings || []).find(function (h) {
        return Number(h.port) === Number(port);
      });
      if (hf) {
        const missingHdr =
          !(hf.hsts && hf.hsts.present) ||
          !(hf.csp && hf.csp.present) ||
          !(hf.x_frame_options && hf.x_frame_options.present) ||
          !(hf.x_content_type_options && hf.x_content_type_options.present);
        if (missingHdr || hf.server_banner_exposed) {
          return true;
        }
      }
    }
    return false;
  }

  function classifyPortState(entry, isIntended, hasDrift) {
    const allLoopback =
      entry.internal.length > 0 &&
      entry.internal.every(function (s) {
        return isLoopbackAddr(s.local_address);
      });

    if (entry.external && entry.external.reachable && !isIntended) {
      return {
        kind: "exposure",
        label: "Exposed Port",
        chipClass: "status-danger",
      };
    }
    if (entry.external && entry.external.reachable && isIntended) {
      if (hasDrift) {
        return {
          kind: "drift",
          label: "TLS / Header Drift",
          chipClass: "status-warn",
        };
      }
      return {
        kind: "public",
        label: "Healthy Public",
        chipClass: "status-ok",
      };
    }
    if (allLoopback) {
      return {
        kind: "loopback",
        label: "Loopback",
        chipClass: "status-neutral",
      };
    }
    if (entry.external && !entry.external.reachable) {
      return {
        kind: "filtered",
        label: "Shielded",
        chipClass: "status-cyan",
      };
    }
    return {
      kind: "unverified",
      label: "Pending probe",
      chipClass: "status-neutral",
    };
  }

  function buildTopologyData() {
    const agentById = {};
    state.agents.forEach(function (a) {
      agentById[a.agent_id] = a;
    });

    const polByAgent = {};
    state.policies.forEach(function (p) {
      polByAgent[p.agent_id] = p;
    });

    const invByAgent = {};
    state.inventories.forEach(function (inv) {
      invByAgent[inv.agent_id] = inv;
    });

    // 1. Collect Sapper perimeter auditors
    const sapperMap = new Map();
    state.agents.forEach(function (a) {
      if (a.role === "role:sapper") {
        sapperMap.set(a.agent_id, {
          id: "sapper:" + a.agent_id,
          agentId: a.agent_id,
          hostname: a.hostname || "",
          version: a.version || "",
          lastSeenAt: a.last_seen_at || "",
          online: isAgentOnline(a.last_seen_at),
          reportsCount: 0,
          placeholder: false,
        });
      }
    });
    state.reports.forEach(function (r) {
      if (r.agent_id && !sapperMap.has(r.agent_id)) {
        sapperMap.set(r.agent_id, {
          id: "sapper:" + r.agent_id,
          agentId: r.agent_id,
          hostname: "",
          version: "",
          lastSeenAt: r.audited_at || "",
          online: isAgentOnline(r.audited_at),
          reportsCount: 0,
          placeholder: false,
        });
      }
      if (r.agent_id && sapperMap.has(r.agent_id)) {
        sapperMap.get(r.agent_id).reportsCount += 1;
      }
    });

    const sapperList = Array.from(sapperMap.values());
    if (sapperList.length === 0) {
      sapperList.push({
        id: "sapper:awaiting",
        agentId: "sapper",
        hostname: "Awaiting auditor",
        version: "",
        lastSeenAt: "",
        online: false,
        reportsCount: 0,
        placeholder: true,
      });
    }

    // 2. Collect Starfort supervised hosts
    const starfortIds = new Set();
    state.inventories.forEach(function (i) {
      starfortIds.add(i.agent_id);
    });
    state.agents.forEach(function (a) {
      if (a.role === "role:starfort") {
        starfortIds.add(a.agent_id);
      }
    });

    const matchedReportTargets = new Set();
    const hosts = [];

    Array.from(starfortIds)
      .sort()
      .forEach(function (agentId) {
        const inv = invByAgent[agentId] || null;
        const ag = agentById[agentId] || null;
        const pol = polByAgent[agentId] || null;
        const intendedPorts = (pol && pol.intended_public_ports) || [];
        const intendedSet = new Set(intendedPorts);
        const matchedReports = matchReportsForHost(inv, pol);

        matchedReports.forEach(function (r) {
          matchedReportTargets.add(String(r.target_host || "").toLowerCase());
        });

        const portMap = new Map();
        ((inv && inv.listening_sockets) || []).forEach(function (sock) {
          if (sock.local_address === "127.0.0.11") {
            return;
          }
          if (!portMap.has(sock.port)) {
            portMap.set(sock.port, { port: sock.port, internal: [], external: null });
          }
          portMap.get(sock.port).internal.push(sock);
        });

        matchedReports.forEach(function (rep) {
          (rep.port_results || []).forEach(function (pr) {
            if (!portMap.has(pr.port)) {
              portMap.set(pr.port, { port: pr.port, internal: [], external: null });
            }
            portMap.get(pr.port).external = {
              targetHost: rep.target_host,
              auditorId: rep.agent_id,
              reachable: pr.reachable,
              latencyMs: pr.latency_ms,
              error: pr.error,
            };
          });
        });

        const ports = [];
        let exposuresCount = 0;
        let driftsCount = 0;

        Array.from(portMap.keys())
          .sort(function (a, b) {
            return a - b;
          })
          .forEach(function (portNum) {
            const entry = portMap.get(portNum);
            const isIntended = intendedSet.has(portNum);
            const drift = isIntended && hasPortDrift(portNum, agentId, matchedReports);
            const verdict = classifyPortState(entry, isIntended, drift);
            if (verdict.kind === "exposure") {
              exposuresCount++;
            } else if (verdict.kind === "drift") {
              driftsCount++;
            }
            const primaryProc =
              (entry.internal.find(function (s) {
                return Boolean(s.process_name);
              }) || {}).process_name || "";

            ports.push({
              port: portNum,
              internal: entry.internal,
              external: entry.external,
              isIntended: isIntended,
              kind: verdict.kind,
              label: verdict.label,
              chipClass: verdict.chipClass,
              processName: primaryProc,
            });
          });

        const osObj = (inv && inv.os) || {};
        const osSummary = [osObj.distribution || osObj.family, osObj.version, osObj.architecture]
          .filter(Boolean)
          .join(" ");
        const extTargets = (pol && pol.external_targets) || [];
        const healthScore = Math.max(8, 100 - exposuresCount * 40 - driftsCount * 15);

        hosts.push({
          id: "host:" + agentId,
          agentId: agentId,
          hostname: (inv && inv.hostname) || (ag && ag.hostname) || agentId,
          osSummary: osSummary || "Linux host",
          kernel: osObj.kernel_version || "",
          lastSeenAt: (ag && ag.last_seen_at) || (inv && inv.collected_at) || "",
          online: isAgentOnline((ag && ag.last_seen_at) || (inv && inv.collected_at)),
          externalTargets: extTargets,
          intendedPorts: intendedPorts,
          matchedReports: matchedReports,
          ports: ports,
          exposuresCount: exposuresCount,
          driftsCount: driftsCount,
          healthScore: healthScore,
          unmapped: false,
        });
      });

    // 3. Unmapped standalone perimeter targets reported by sapper
    state.reports.forEach(function (rep) {
      const key = String(rep.target_host || "").toLowerCase();
      if (!key || matchedReportTargets.has(key)) {
        return;
      }
      matchedReportTargets.add(key);

      const ports = [];
      let exposuresCount = 0;
      (rep.port_results || []).forEach(function (pr) {
        const drift = hasPortDrift(pr.port, "", [rep]);
        const kind = pr.reachable ? (drift ? "drift" : "exposure") : "filtered";
        if (kind === "exposure") {
          exposuresCount++;
        }
        ports.push({
          port: pr.port,
          internal: [],
          external: {
            targetHost: rep.target_host,
            auditorId: rep.agent_id,
            reachable: pr.reachable,
            latencyMs: pr.latency_ms,
            error: pr.error,
          },
          isIntended: false,
          kind: kind,
          label: pr.reachable ? "Unmapped open" : "Closed",
          chipClass: pr.reachable ? "status-warn" : "status-cyan",
          processName: "",
        });
      });

      hosts.push({
        id: "host:unmapped:" + rep.target_host,
        agentId: rep.target_host,
        hostname: rep.target_host,
        osSummary: "Unmapped target",
        kernel: "",
        lastSeenAt: rep.audited_at || "",
        online: false,
        externalTargets: [rep.target_host],
        intendedPorts: [],
        matchedReports: [rep],
        ports: ports,
        exposuresCount: exposuresCount,
        driftsCount: 0,
        healthScore: exposuresCount > 0 ? 55 : 100,
        unmapped: true,
      });
    });

    return {
      sappers: sapperList,
      hosts: hosts,
    };
  }

  function portMatchesFilters(portObj, hostObj) {
    if (state.portFilter !== "all" && portObj.kind !== state.portFilter) {
      return false;
    }
    const q = state.topologySearch.trim().toLowerCase();
    if (!q) {
      return true;
    }
    if (
      String(portObj.port).indexOf(q) !== -1 ||
      String(portObj.processName || "").toLowerCase().indexOf(q) !== -1 ||
      String(portObj.kind || "").toLowerCase().indexOf(q) !== -1 ||
      String(hostObj.agentId || "").toLowerCase().indexOf(q) !== -1 ||
      String(hostObj.hostname || "").toLowerCase().indexOf(q) !== -1
    ) {
      return true;
    }
    return false;
  }

  /* =========================================================================
   * Summary KPI Strip
   * ========================================================================= */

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

    const ring = $("kpi-posture-ring");
    const postureCard = $("kpi-posture-card");
    const ringCircumference = 88;

    if (!state.authenticated) {
      postureCard.className = "summary-metric summary-metric-primary";
      ring.setAttribute("stroke-dashoffset", String(ringCircumference));
      $("kpi-posture").textContent = "Locked";
      $("kpi-posture-sub").textContent = "Sign in required";
    } else if (state.agents.length === 0 && state.reports.length === 0 && state.inventories.length === 0) {
      postureCard.className = "summary-metric summary-metric-primary";
      ring.setAttribute("stroke-dashoffset", "66");
      $("kpi-posture").textContent = "Awaiting";
      $("kpi-posture-sub").textContent = "No agent telemetry";
    } else {
      const score = Math.max(5, 100 - exposures * 35 - drifts * 12);
      const offset = Math.round(ringCircumference * (1 - score / 100));
      ring.setAttribute("stroke-dashoffset", String(offset));
      if (exposures > 0) {
        postureCard.className = "summary-metric summary-metric-primary metric-tone-danger";
        $("kpi-posture").textContent = "Exposed " + score + "%";
        $("kpi-posture-sub").textContent = exposures + (exposures === 1 ? " open exposure" : " open exposures");
      } else if (drifts > 0) {
        postureCard.className = "summary-metric summary-metric-primary metric-tone-warn";
        $("kpi-posture").textContent = "Drift " + score + "%";
        $("kpi-posture-sub").textContent = drifts + (drifts === 1 ? " drift finding" : " drift findings");
      } else {
        postureCard.className = "summary-metric summary-metric-primary metric-tone-ok";
        $("kpi-posture").textContent = "Verified 100%";
        $("kpi-posture-sub").textContent = "Policy aligned";
      }
    }

    $("kpi-agents").textContent = String(state.agents.length);
    $("kpi-agents-sub").textContent =
      starfortCount + (starfortCount === 1 ? " host, " : " hosts, ") + sapperCount + (sapperCount === 1 ? " auditor" : " auditors");

    $("kpi-exposures").textContent = String(exposures);
    $("kpi-exposures-icon").className =
      "metric-icon " + (exposures > 0 ? "metric-icon-danger" : "metric-icon-neutral");
    $("kpi-exposures-sub").textContent =
      exposures > 0 ? "Action needed" : resolvedFindings.length > 0 ? resolvedFindings.length + " resolved" : "Clear";

    $("kpi-drifts").textContent = String(drifts);
    $("kpi-drifts-icon").className = "metric-icon " + (drifts > 0 ? "metric-icon-warn" : "metric-icon-neutral");
    $("kpi-drifts-sub").textContent = state.reports.length + (state.reports.length === 1 ? " report" : " reports");

    $("kpi-tasks").textContent = String(state.tasks.length);
    $("kpi-tasks-sub").textContent = verifyJobs + " re-audited";

    // Tab counts
    $("badge-tab-topology").textContent = String(state.inventories.length || state.reports.length);
    const postureCount = state.reports.reduce(function (acc, r) {
      return acc + ((r.tls_findings || []).length + (r.http_findings || []).length);
    }, 0);
    $("badge-tab-posture").textContent = String(postureCount);

    const remBadge = $("badge-tab-remediation");
    remBadge.textContent = String(openFindings.length);
    remBadge.classList.toggle("tab-count-alert", openFindings.length > 0);

    $("badge-tab-inventory").textContent = String(totalSockets + totalPackages);
    $("badge-tab-pki").textContent = String(state.agents.length + state.revocations.length);
  }

  /* =========================================================================
   * Dynamic SVG Supervision Map (Layout, Render, Pan/Zoom, Drag & Inspector)
   * ========================================================================= */

  function starFortPolygonPoints(cx, cy, outerR, innerR, pointsCount) {
    const coords = [];
    const step = Math.PI / pointsCount;
    for (let i = 0; i < pointsCount * 2; i++) {
      const r = i % 2 === 0 ? outerR : innerR;
      const angle = i * step - Math.PI / 2;
      const px = (cx + Math.cos(angle) * r).toFixed(1);
      const py = (cy + Math.sin(angle) * r).toFixed(1);
      coords.push(px + "," + py);
    }
    return coords.join(" ");
  }

  function buildGraphModel(topo) {
    const q = state.topologySearch.trim().toLowerCase();

    const filteredHosts = topo.hosts.filter(function (h) {
      if (!q) {
        return true;
      }
      const hostMatch =
        h.agentId.toLowerCase().indexOf(q) !== -1 ||
        h.hostname.toLowerCase().indexOf(q) !== -1 ||
        h.externalTargets.some(function (t) {
          return String(t).toLowerCase().indexOf(q) !== -1;
        });
      if (hostMatch) {
        return true;
      }
      return h.ports.some(function (p) {
        return portMatchesFilters(p, h);
      });
    });

    // Compute per-host satellites & vertical span
    const hostEntries = filteredHosts.map(function (h) {
      const visiblePorts = h.ports.filter(function (p) {
        return portMatchesFilters(p, h);
      });
      const outerPorts = visiblePorts.filter(function (p) {
        return p.kind !== "loopback";
      });
      const loopbackPorts = visiblePorts.filter(function (p) {
        return p.kind === "loopback";
      });
      const span = Math.max(190, outerPorts.length * 42 + 78);
      return {
        host: h,
        outerPorts: outerPorts,
        loopbackPorts: loopbackPorts,
        span: span,
      };
    });

    const totalHostsSpan = hostEntries.reduce(function (acc, e) {
      return acc + e.span;
    }, 0);
    const centerY = Math.max(SVG_VIEW_H / 2, totalHostsSpan / 2 + 44);

    // Bastion position
    const bastionSaved = state.nodePositions["bastion:vauban-server"];
    const bastion = {
      id: "bastion:vauban-server",
      x: bastionSaved ? bastionSaved.x : 465,
      y: bastionSaved ? bastionSaved.y : centerY,
    };

    // Sapper positions (Perimeter zone, left)
    const sapperGap = 148;
    const sapperStartY = centerY - ((topo.sappers.length - 1) * sapperGap) / 2;
    const sappers = topo.sappers.map(function (s, idx) {
      const saved = state.nodePositions[s.id];
      return Object.assign({}, s, {
        x: saved ? saved.x : 155,
        y: saved ? saved.y : sapperStartY + idx * sapperGap,
      });
    });

    // Host positions (Supervised fleet zone, right) + relative satellite offsets
    let cursorY = centerY - totalHostsSpan / 2;
    const hosts = hostEntries.map(function (entry) {
      const autoY = cursorY + entry.span / 2;
      cursorY += entry.span;
      const saved = state.nodePositions[entry.host.id];
      const hx = saved ? saved.x : 785;
      const hy = saved ? saved.y : autoY;

      const count = entry.outerPorts.length;
      const pitch = 40;
      const satellites = entry.outerPorts.map(function (p, idx) {
        const offsetIdx = idx - (count - 1) / 2;
        const dy = offsetIdx * pitch;
        const curveX = Math.min(28, Math.abs(offsetIdx) * 6);
        const dx = 165 - curveX;
        return {
          id: "sat:" + entry.host.agentId + ":" + p.port,
          hostId: entry.host.id,
          agentId: entry.host.agentId,
          unmapped: entry.host.unmapped,
          portObj: p,
          dx: dx,
          dy: dy,
        };
      });

      const maxLoopChips = state.portFilter === "loopback" ? 6 : 2;
      const shownLoops = entry.loopbackPorts.slice(0, maxLoopChips);
      const hiddenLoopCount = Math.max(0, entry.loopbackPorts.length - shownLoops.length);
      const loopbackChips = shownLoops.map(function (lp, idx) {
        return {
          id: "sat:" + entry.host.agentId + ":" + lp.port,
          hostId: entry.host.id,
          agentId: entry.host.agentId,
          portObj: lp,
          summaryPorts: null,
          label: ":" + lp.port + " local",
          dx: 0,
          dy: 94 + idx * 26,
        };
      });
      if (hiddenLoopCount > 0) {
        loopbackChips.push({
          id: "loopback:" + entry.host.agentId,
          hostId: entry.host.id,
          agentId: entry.host.agentId,
          portObj: null,
          summaryPorts: entry.loopbackPorts,
          label: "+" + hiddenLoopCount + " loopback",
          dx: 0,
          dy: 94 + shownLoops.length * 26,
        });
      }

      return {
        id: entry.host.id,
        data: entry.host,
        x: hx,
        y: hy,
        satellites: satellites,
        loopbackChips: loopbackChips,
      };
    });

    return {
      centerY: centerY,
      bastion: bastion,
      sappers: sappers,
      hosts: hosts,
    };
  }

  function pullSapperCurveD(sapper, bastion) {
    const sx = sapper.x + 104;
    const sy = sapper.y;
    const tx = bastion.x - 58;
    const ty = bastion.y;
    const c1x = sx + (tx - sx) * 0.48;
    const c2x = tx - (tx - sx) * 0.42;
    return (
      "M " +
      sx.toFixed(1) +
      " " +
      sy.toFixed(1) +
      " C " +
      c1x.toFixed(1) +
      " " +
      sy.toFixed(1) +
      ", " +
      c2x.toFixed(1) +
      " " +
      ty.toFixed(1) +
      ", " +
      tx.toFixed(1) +
      " " +
      ty.toFixed(1)
    );
  }

  function pullHostCurveD(host, bastion) {
    const sx = host.x - 46;
    const sy = host.y;
    const tx = bastion.x + 58;
    const ty = bastion.y;
    const c1x = sx - (sx - tx) * 0.48;
    const c2x = tx + (sx - tx) * 0.42;
    return (
      "M " +
      sx.toFixed(1) +
      " " +
      sy.toFixed(1) +
      " C " +
      c1x.toFixed(1) +
      " " +
      sy.toFixed(1) +
      ", " +
      c2x.toFixed(1) +
      " " +
      ty.toFixed(1) +
      ", " +
      tx.toFixed(1) +
      " " +
      ty.toFixed(1)
    );
  }

  function probeArcCurveD(sapper, host, sat, bastion) {
    const sx = sapper.x + 36;
    const sy = sapper.y - 24;
    const tx = host.x + sat.dx - 54;
    const ty = host.y + sat.dy;
    const archAbove = ty <= bastion.y + 40;
    const apexY = archAbove
      ? Math.min(sy, ty, bastion.y) - 135
      : Math.max(sy, ty, bastion.y) + 135;
    const midX = (sx + tx) / 2;
    return (
      "M " +
      sx.toFixed(1) +
      " " +
      sy.toFixed(1) +
      " Q " +
      midX.toFixed(1) +
      " " +
      apexY.toFixed(1) +
      " " +
      tx.toFixed(1) +
      " " +
      ty.toFixed(1)
    );
  }

  function spokeCurveD(sat) {
    const sx = 42;
    const sy = 0;
    const tx = sat.dx - 54;
    const ty = sat.dy;
    const cx1 = sx + (tx - sx) * 0.5;
    return (
      "M " +
      sx +
      " " +
      sy +
      " C " +
      cx1.toFixed(1) +
      " 0, " +
      cx1.toFixed(1) +
      " " +
      ty.toFixed(1) +
      ", " +
      tx.toFixed(1) +
      " " +
      ty.toFixed(1)
    );
  }

  function applyViewportTransform() {
    const vp = $("map-viewport");
    if (!vp) {
      return;
    }
    const t = state.mapTransform;
    vp.setAttribute(
      "transform",
      "translate(" + t.x.toFixed(2) + ", " + t.y.toFixed(2) + ") scale(" + t.scale.toFixed(4) + ")"
    );
  }

  function fitMapToGraph(graph) {
    if (!graph) {
      return;
    }
    let minX = graph.bastion.x - 90;
    let maxX = graph.bastion.x + 90;
    let minY = graph.bastion.y - 100;
    let maxY = graph.bastion.y + 100;

    graph.sappers.forEach(function (s) {
      minX = Math.min(minX, s.x - 122);
      maxX = Math.max(maxX, s.x + 122);
      minY = Math.min(minY, s.y - 75);
      maxY = Math.max(maxY, s.y + 85);
    });

    graph.hosts.forEach(function (h) {
      minX = Math.min(minX, h.x - 80);
      maxX = Math.max(maxX, h.x + 95);
      minY = Math.min(minY, h.y - 85);
      maxY = Math.max(maxY, h.y + 115);
      h.satellites.forEach(function (sat) {
        maxX = Math.max(maxX, h.x + sat.dx + 105);
        minY = Math.min(minY, h.y + sat.dy - 36);
        maxY = Math.max(maxY, h.y + sat.dy + 36);
      });
      h.loopbackChips.forEach(function (lc) {
        maxY = Math.max(maxY, h.y + lc.dy + 26);
      });
    });

    minY = Math.min(minY, 24);
    const padX = 56;
    const padY = 54;
    const contentW = Math.max(400, maxX - minX + padX * 2);
    const contentH = Math.max(320, maxY - minY + padY * 2);

    const scale = Math.min(1.08, Math.max(0.48, Math.min(SVG_VIEW_W / contentW, SVG_VIEW_H / contentH)));
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;

    state.mapTransform.scale = scale;
    state.mapTransform.x = SVG_VIEW_W / 2 - cx * scale;
    state.mapTransform.y = SVG_VIEW_H / 2 - cy * scale;
    applyViewportTransform();
  }

  function satelliteIconSVG(kind) {
    if (kind === "exposure") {
      return '<g class="sat-icon" transform="translate(-43, -7)"><path d="M7 2 13 12 1 12Z"/><line x1="7" y1="5.6" x2="7" y2="8.4"/><circle cx="7" cy="10.3" r="0.5"/></g>';
    }
    if (kind === "drift") {
      return '<g class="sat-icon" transform="translate(-43, -7)"><rect x="2" y="6" width="10" height="7" rx="1.5"/><path d="M4.5 6V4.2a2.5 2.5 0 0 1 4.6-1.3"/></g>';
    }
    if (kind === "public") {
      return '<g class="sat-icon" transform="translate(-43, -7)"><path d="M7 13s5-2.5 5-6.2V2.6L7 1 2 2.6v4.2C2 10.5 7 13 7 13Z"/><polyline points="4.8 7 6.4 8.6 9.4 5.5"/></g>';
    }
    if (kind === "filtered") {
      return '<g class="sat-icon" transform="translate(-43, -7)"><path d="M7 13s5-2.5 5-6.2V2.6L7 1 2 2.6v4.2C2 10.5 7 13 7 13Z"/><line x1="4.6" y1="7" x2="9.4" y2="7"/></g>';
    }
    return '<g class="sat-icon" transform="translate(-43, -7)"><circle cx="7" cy="7" r="4.8"/></g>';
  }

  function renderSupervisionMap(topo) {
    const zonesLayer = $("map-zones-layer");
    const edgesLayer = $("map-edges-layer");
    const nodesLayer = $("map-nodes-layer");
    const emptyOverlay = $("map-empty-overlay");

    const hasTelemetry = state.authenticated && (topo.hosts.length > 0 || state.agents.length > 0);
    if (!state.authenticated) {
      emptyOverlay.classList.remove("hidden");
      $("map-empty-title").textContent = "Console locked";
      $("map-empty-sub").textContent = "Sign in with your bearer token to view the supervision map.";
    } else if (topo.hosts.length === 0 && state.agents.length === 0) {
      emptyOverlay.classList.remove("hidden");
      $("map-empty-title").textContent = "Awaiting fleet check-in";
      $("map-empty-sub").textContent = "Connect a starfort host or queue an external perimeter audit.";
    } else {
      emptyOverlay.classList.add("hidden");
    }

    const graph = buildGraphModel(topo);
    state.currentGraph = graph;

    const layoutSig =
      graph.sappers.length +
      ":" +
      graph.hosts
        .map(function (h) {
          return h.id + "(" + h.satellites.length + ")";
        })
        .join(",");
    const shouldAutoFit = layoutSig !== state.lastLayoutSignature;
    state.lastLayoutSignature = layoutSig;

    // 1. Zones Layer (quiet architectural column guides)
    const guideBottom = Math.max(580, graph.centerY * 2 - 20);
    zonesLayer.innerHTML =
      '<text class="map-zone-title" x="155" y="34" text-anchor="middle">Perimeter auditors</text>' +
      '<text class="map-zone-title" x="465" y="34" text-anchor="middle">Control bastion</text>' +
      '<text class="map-zone-title" x="855" y="34" text-anchor="middle">Supervised fleet</text>' +
      '<line class="map-zone-rule" x1="305" y1="24" x2="305" y2="' +
      guideBottom +
      '" />' +
      '<line class="map-zone-rule" x1="625" y1="24" x2="625" y2="' +
      guideBottom +
      '" />';

    // 2. Edges Layer (mTLS pull connections + external sapper probe arcs)
    const edgeParts = [];

    graph.sappers.forEach(function (sap) {
      const d = pullSapperCurveD(sap, graph.bastion);
      const cls = sap.placeholder ? "edge-pull-idle" : "edge-pull";
      const marker = sap.placeholder ? "" : ' marker-end="url(#arrow-pull)"';
      const midX = ((sap.x + 104 + graph.bastion.x - 58) / 2).toFixed(1);
      const midY = ((sap.y + graph.bastion.y) / 2).toFixed(1);

      edgeParts.push(
        '<path id="edge-pull-' +
          esc(sap.id) +
          '" class="' +
          cls +
          '" d="' +
          d +
          '"' +
          marker +
          "><title>Outbound TLS 1.3 mTLS pull from " +
          esc(sap.agentId) +
          " to vauban-server</title></path>"
      );
      if (!sap.placeholder) {
        edgeParts.push(
          '<g id="tag-pull-' +
            esc(sap.id) +
            '" transform="translate(' +
            midX +
            ", " +
            midY +
            ')">' +
            '<rect class="edge-pull-tag" x="-22" y="-9" width="44" height="18" rx="9" />' +
            '<text class="edge-pull-text" x="0" y="3.5" text-anchor="middle">mTLS</text>' +
            "</g>"
        );
      }
    });

    graph.hosts.forEach(function (h) {
      if (!h.data.unmapped) {
        const d = pullHostCurveD(h, graph.bastion);
        const midX = ((h.x - 46 + graph.bastion.x + 58) / 2).toFixed(1);
        const midY = ((h.y + graph.bastion.y) / 2).toFixed(1);

        edgeParts.push(
          '<path id="edge-pull-' +
            esc(h.id) +
            '" class="edge-pull" d="' +
            d +
            '" marker-end="url(#arrow-pull)"><title>Outbound TLS 1.3 mTLS pull from ' +
            esc(h.data.agentId) +
            " to vauban-server</title></path>"
        );
        edgeParts.push(
          '<g id="tag-pull-' +
            esc(h.id) +
            '" transform="translate(' +
            midX +
            ", " +
            midY +
            ')">' +
            '<rect class="edge-pull-tag" x="-22" y="-9" width="44" height="18" rx="9" />' +
            '<text class="edge-pull-text" x="0" y="3.5" text-anchor="middle">mTLS</text>' +
            "</g>"
        );
      }

      // Probe arcs from sapper to unexpected exposures (and selected drift ports)
      h.satellites.forEach(function (sat) {
        const isExposure = sat.portObj.kind === "exposure";
        const isSelectedDrift = sat.portObj.kind === "drift" && state.selectedNodeId === sat.id;
        if (!isExposure && !isSelectedDrift) {
          return;
        }
        const auditorId = (sat.portObj.external && sat.portObj.external.auditorId) || "";
        const sourceSapper =
          graph.sappers.find(function (s) {
            return s.agentId === auditorId;
          }) || graph.sappers[0];
        if (!sourceSapper) {
          return;
        }
        const arcD = probeArcCurveD(sourceSapper, h, sat, graph.bastion);
        const cls = isExposure ? "edge-probe-danger" : "edge-probe-warn";
        const marker = isExposure ? "url(#arrow-probe-danger)" : "url(#arrow-probe-warn)";
        edgeParts.push(
          '<path data-probe-arc="1" data-sapper-id="' +
            esc(sourceSapper.id) +
            '" data-host-id="' +
            esc(h.id) +
            '" data-sat-id="' +
            esc(sat.id) +
            '" class="' +
            cls +
            '" d="' +
            arcD +
            '" marker-end="' +
            marker +
            '"><title>External TCP probe from ' +
            esc(sourceSapper.agentId) +
            " reached port " +
            esc(sat.portObj.port) +
            "</title></path>"
        );
      });
    });

    edgesLayer.innerHTML = edgeParts.join("");

    // 3. Nodes Layer (Sappers, Bastion Hub, Starfort Hosts + Orbiting Satellites)
    const nodeParts = [];

    // 3a. Sapper Auditor Nodes
    graph.sappers.forEach(function (sap) {
      const selected = state.selectedNodeId === sap.id ? " is-selected" : "";
      const hbClass = sap.online ? "hb-online" : "hb-idle";
      const subText = sap.placeholder
        ? "No auditor active"
        : sap.reportsCount + (sap.reportsCount === 1 ? " report" : " reports");

      nodeParts.push(
        '<g class="map-node-group map-draggable' +
          selected +
          '" data-node-id="' +
          esc(sap.id) +
          '" data-drag-id="' +
          esc(sap.id) +
          '" data-inspect-id="' +
          esc(sap.id) +
          '" transform="translate(' +
          sap.x.toFixed(1) +
          ", " +
          sap.y.toFixed(1) +
          ')">' +
          "<title>" +
          esc(sap.agentId) +
          " — External perimeter auditor (drag to move, click to inspect)</title>" +
          '<rect class="node-shell" x="-104" y="-28" width="208" height="56" rx="28" />' +
          '<g transform="translate(-88, -11)" stroke="#38BDF8" stroke-width="1.75" fill="none" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="11" cy="11" r="8.5" /><circle cx="11" cy="11" r="4" /><path d="M11 11 16.8 5.2" />' +
          "</g>" +
          '<text class="node-title" x="-56" y="-3" text-anchor="start">' +
          esc(trunc(sap.agentId, 18)) +
          "</text>" +
          '<text class="node-caption" x="-56" y="13" text-anchor="start">' +
          esc(subText) +
          "</text>" +
          '<circle class="' +
          hbClass +
          '" cx="88" cy="-18" r="4.8" />' +
          "</g>"
      );
    });

    // 3b. Vauban-Server Star-Fort Bastion Hub
    const b = graph.bastion;
    const bSelected = state.selectedNodeId === b.id ? " is-selected" : "";
    const outerStar = starFortPolygonPoints(0, 0, 52, 38, 8);
    const innerHex = starFortPolygonPoints(0, 0, 27, 27, 6);

    nodeParts.push(
      '<g class="map-node-group' +
        bSelected +
        '" data-node-id="' +
        esc(b.id) +
        '" data-inspect-id="' +
        esc(b.id) +
        '" transform="translate(' +
        b.x.toFixed(1) +
        ", " +
        b.y.toFixed(1) +
        ')">' +
        "<title>vauban-server — Inside-out correlation engine &amp; TLS 1.3 mTLS hub</title>" +
        '<circle cx="0" cy="0" r="78" fill="url(#bastion-halo)" />' +
        '<polygon class="bastion-star" points="' +
        outerStar +
        '" />' +
        '<polygon class="bastion-inner" points="' +
        innerHex +
        '" />' +
        '<g transform="translate(-11, -12)" stroke="#38BDF8" stroke-width="1.85" fill="none" stroke-linecap="round" stroke-linejoin="round">' +
        '<rect x="4" y="11" width="14" height="9" rx="2" />' +
        '<path d="M7.5 11V7.5a3.5 3.5 0 0 1 7 0V11" />' +
        "</g>" +
        '<text class="node-title" x="0" y="70" text-anchor="middle">vauban-server</text>' +
        '<text class="node-caption" x="0" y="86" text-anchor="middle">TLS 1.3 bastion · ' +
        esc(state.policies.length) +
        (state.policies.length === 1 ? " policy" : " policies") +
        "</text>" +
        "</g>"
    );

    // 3c. Supervised Starfort Machine Nodes + Orbiting Port Satellites + Loopback Inner Chips
    graph.hosts.forEach(function (h) {
      const hostSelected = state.selectedNodeId === h.id ? " is-selected" : "";
      const ringCirc = 226.2;
      const ringOffset = (ringCirc * (1 - h.data.healthScore / 100)).toFixed(1);
      const ringClass =
        h.data.exposuresCount > 0
          ? "health-ring-danger"
          : h.data.driftsCount > 0
          ? "health-ring-warn"
          : "health-ring-ok";
      const hbClass = h.data.online ? "hb-online" : "hb-idle";

      const subParts = [];
      // Spokes from host to each outer port satellite
      h.satellites.forEach(function (sat) {
        const spD = spokeCurveD(sat);
        const spCls =
          sat.portObj.kind === "exposure"
            ? "edge-spoke edge-spoke-exposure"
            : sat.portObj.kind === "drift"
            ? "edge-spoke edge-spoke-drift"
            : sat.portObj.kind === "public"
            ? "edge-spoke edge-spoke-public"
            : sat.portObj.kind === "filtered"
            ? "edge-spoke edge-spoke-filtered"
            : "edge-spoke";
        subParts.push('<path class="' + spCls + '" d="' + spD + '" />');

        // Shield-check emblem directly on spoke for firewall-filtered ports
        if (sat.portObj.kind === "filtered") {
          const mx = ((42 + sat.dx - 54) / 2).toFixed(1);
          const my = (sat.dy * 0.5).toFixed(1);
          subParts.push(
            '<g transform="translate(' +
              mx +
              ", " +
              my +
              ')"><title>Blocked at host firewall</title>' +
              '<circle class="spoke-shield-bg" cx="0" cy="0" r="8.5" />' +
              '<path class="spoke-shield-icon" d="M0 5s3.8-1.9 3.8-4.7V-2.8L0-4 -3.8-2.8v3.1C-3.8 3.1 0 5 0 5Z" />' +
              "</g>"
          );
        }
      });

      // Host Core Chassis (distinct solid supervised vs dashed unmapped target)
      const isUnmapped = h.data.unmapped;
      const chassisRingHTML = isUnmapped
        ? '<circle class="health-ring-unmapped" cx="0" cy="0" r="36" />'
        : '<circle class="health-ring-track" cx="0" cy="0" r="36" />' +
          '<circle class="' +
          ringClass +
          '" cx="0" cy="0" r="36" stroke-dasharray="226.2" stroke-dashoffset="' +
          ringOffset +
          '" transform="rotate(-90 0 0)" />';
      const shellClass = isUnmapped ? "node-shell node-shell-unmapped" : "node-shell";
      const innerGlyph = isUnmapped
        ? '<g transform="translate(-10, -10)" stroke="#8A9BB0" stroke-width="1.65" fill="none" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="10" cy="10" r="7.5" /><circle cx="10" cy="10" r="3" />' +
          "</g>"
        : '<g transform="translate(-10, -10)" stroke="#E8EEF5" stroke-width="1.65" fill="none" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="2" y="3" width="16" height="5.5" rx="1.3" />' +
          '<rect x="2" y="11.5" width="16" height="5.5" rx="1.3" />' +
          '<circle cx="5.5" cy="5.75" r="0.8" />' +
          '<circle cx="5.5" cy="14.25" r="0.8" />' +
          "</g>";
      const attributionCaption = isUnmapped
        ? "Outside · unmapped"
        : "Inside · " + trunc(h.data.agentId, 16);

      subParts.push(
        '<g class="host-core" data-inspect-id="' +
          esc(h.id) +
          '">' +
          "<title>" +
          esc(h.data.hostname) +
          (isUnmapped
            ? " — Unmapped external sapper target (map in Exposure policy)"
            : " — Supervised by starfort (" + esc(h.data.agentId) + ")") +
          "</title>" +
          chassisRingHTML +
          '<circle class="' +
          shellClass +
          '" cx="0" cy="0" r="29" />' +
          innerGlyph +
          (isUnmapped ? "" : '<circle class="' + hbClass + '" cx="22" cy="-22" r="5" />') +
          '<text class="node-title" x="0" y="53" text-anchor="middle">' +
          esc(trunc(h.data.hostname, 20)) +
          "</text>" +
          '<text class="node-caption" x="0" y="69" text-anchor="middle">' +
          esc(attributionCaption) +
          "</text>" +
          "</g>"
      );

      // Tucked Inner Loopback Chips (127.0.0.1 / ::1)
      h.loopbackChips.forEach(function (lc) {
        const lcSelected = state.selectedNodeId === lc.id ? " is-selected" : "";
        subParts.push(
          '<g class="sat-node sat-loopback' +
            lcSelected +
            '" data-inspect-id="' +
            esc(lc.id) +
            '" transform="translate(' +
            lc.dx +
            ", " +
            lc.dy +
            ')">' +
            "<title>Internal loopback socket (127.0.0.1 / ::1) — isolated from perimeter</title>" +
            '<rect class="sat-pill" x="-46" y="-10" width="92" height="20" rx="10" />' +
            '<text class="sat-text" x="0" y="3.5" text-anchor="middle">' +
            esc(lc.label) +
            "</text>" +
            "</g>"
        );
      });

      // Orbiting External / Service Port Satellites
      h.satellites.forEach(function (sat) {
        const satSelected = state.selectedNodeId === sat.id ? " is-selected" : "";
        const procShort = sat.portObj.processName ? " " + trunc(sat.portObj.processName, 10) : "";
        const label = ":" + sat.portObj.port + procShort;
        const pillW = Math.round(Math.max(102, 44 + label.length * 7.2));
        const pulseHalo =
          sat.portObj.kind === "exposure"
            ? '<circle class="pulse-exposure" cx="0" cy="0" r="32" fill="url(#exposure-halo)" />'
            : "";

        subParts.push(
          '<g class="sat-node sat-' +
            esc(sat.portObj.kind) +
            satSelected +
            '" data-inspect-id="' +
            esc(sat.id) +
            '" transform="translate(' +
            sat.dx.toFixed(1) +
            ", " +
            sat.dy.toFixed(1) +
            ')">' +
            "<title>Port " +
            esc(sat.portObj.port) +
            (sat.portObj.processName ? " (" + esc(sat.portObj.processName) + ")" : "") +
            " — " +
            esc(sat.portObj.label) +
            "</title>" +
            pulseHalo +
            '<rect class="sat-pill" x="-54" y="-14" width="' +
            pillW +
            '" height="28" rx="14" />' +
            satelliteIconSVG(sat.portObj.kind) +
            '<text class="sat-text" x="-23" y="4">' +
            esc(label) +
            "</text>" +
            "</g>"
        );
      });

      nodeParts.push(
        '<g class="map-node-group map-draggable' +
          hostSelected +
          '" data-node-id="' +
          esc(h.id) +
          '" data-drag-id="' +
          esc(h.id) +
          '" transform="translate(' +
          h.x.toFixed(1) +
          ", " +
          h.y.toFixed(1) +
          ')">' +
          subParts.join("") +
          "</g>"
      );
    });

    nodesLayer.innerHTML = nodeParts.join("");

    if (shouldAutoFit && hasTelemetry) {
      fitMapToGraph(graph);
    } else {
      applyViewportTransform();
    }

    if (state.selectedNodeId) {
      renderNodeInspector(topo);
    }
  }

  function updateConnectedEdgesDuringDrag(draggedId) {
    const graph = state.currentGraph;
    if (!graph) {
      return;
    }

    const sap = graph.sappers.find(function (s) {
      return s.id === draggedId;
    });
    if (sap) {
      const pullEl = $("edge-pull-" + sap.id);
      if (pullEl) {
        pullEl.setAttribute("d", pullSapperCurveD(sap, graph.bastion));
      }
      const tagEl = $("tag-pull-" + sap.id);
      if (tagEl) {
        const mx = ((sap.x + 104 + graph.bastion.x - 58) / 2).toFixed(1);
        const my = ((sap.y + graph.bastion.y) / 2).toFixed(1);
        tagEl.setAttribute("transform", "translate(" + mx + ", " + my + ")");
      }
    }

    const host = graph.hosts.find(function (h) {
      return h.id === draggedId;
    });
    if (host) {
      const pullEl = $("edge-pull-" + host.id);
      if (pullEl) {
        pullEl.setAttribute("d", pullHostCurveD(host, graph.bastion));
      }
      const tagEl = $("tag-pull-" + host.id);
      if (tagEl) {
        const mx = ((host.x - 46 + graph.bastion.x + 58) / 2).toFixed(1);
        const my = ((host.y + graph.bastion.y) / 2).toFixed(1);
        tagEl.setAttribute("transform", "translate(" + mx + ", " + my + ")");
      }
    }

    // Update any sapper -> satellite probe arcs attached to the dragged node
    document.querySelectorAll("[data-probe-arc]").forEach(function (arcEl) {
      const sId = arcEl.getAttribute("data-sapper-id");
      const hId = arcEl.getAttribute("data-host-id");
      if (sId !== draggedId && hId !== draggedId) {
        return;
      }
      const sObj = graph.sappers.find(function (x) {
        return x.id === sId;
      });
      const hObj = graph.hosts.find(function (x) {
        return x.id === hId;
      });
      const satId = arcEl.getAttribute("data-sat-id");
      const satObj =
        hObj &&
        hObj.satellites.find(function (x) {
          return x.id === satId;
        });
      if (sObj && hObj && satObj) {
        arcEl.setAttribute("d", probeArcCurveD(sObj, hObj, satObj, graph.bastion));
      }
    });
  }

  /* =========================================================================
   * Contextual Node Inspector
   * ========================================================================= */

  function kvRowHTML(key, valHTML) {
    return '<div class="kv-row"><span class="kv-key">' + esc(key) + '</span><span class="kv-val">' + valHTML + "</span></div>";
  }

  function hostInspectorAllowlistHTML(caps) {
    if (!caps) {
      return (
        '<div class="inspector-section-box">' +
        '<div class="inspector-caps-head"><span>Local allowlist</span><span class="cap-empty">Not reported</span></div>' +
        "</div>"
      );
    }
    const metaParts = [caps.firewall_backend, caps.package_manager].filter(Boolean);
    const portsHTML = caps.allowed_firewall_ports.length
      ? caps.allowed_firewall_ports
          .map(function (p) {
            return '<span class="cap-chip-static">:' + esc(p) + "</span>";
          })
          .join("")
      : '<span class="cap-empty">No ports</span>';
    const svcsHTML = caps.allowed_services.length
      ? caps.allowed_services
          .map(function (u) {
            return '<span class="cap-chip-static" title="' + esc(u) + '">' + esc(trunc(u, 26)) + "</span>";
          })
          .join("")
      : '<span class="cap-empty">No services</span>';
    const pkgsHTML = caps.allowed_packages.length
      ? '<div class="caps-group"><span class="caps-label">Packages</span>' +
        caps.allowed_packages
          .map(function (pk) {
            return '<span class="cap-chip-static">' + esc(pk) + "</span>";
          })
          .join("") +
        "</div>"
      : "";

    return (
      '<div class="inspector-section-box">' +
      '<div class="inspector-caps-head"><span>Local allowlist</span>' +
      (metaParts.length ? '<span class="mono cap-empty">' + esc(metaParts.join(" · ")) + "</span>" : "") +
      "</div>" +
      '<div class="inspector-caps-list">' +
      '<div class="caps-group"><span class="caps-label">Ports</span>' +
      portsHTML +
      "</div>" +
      '<div class="caps-group"><span class="caps-label">Services</span>' +
      svcsHTML +
      "</div>" +
      pkgsHTML +
      "</div></div>"
    );
  }

  function closeNodeInspector() {
    state.selectedNodeId = "";
    $("node-inspector").classList.add("hidden");
    document.querySelectorAll("#supervision-svg .is-selected").forEach(function (el) {
      el.classList.remove("is-selected");
    });
  }

  function selectMapNode(inspectId, topoData) {
    state.selectedNodeId = inspectId || "";
    const topo = topoData || buildTopologyData();
    renderSupervisionMap(topo);
    renderNodeInspector(topo);
  }

  function renderNodeInspector(topo) {
    const panel = $("node-inspector");
    const id = state.selectedNodeId;
    if (!id) {
      panel.classList.add("hidden");
      return;
    }

    const iconEl = $("inspector-icon");
    const titleEl = $("inspector-title");
    const subEl = $("inspector-subtitle");
    const bodyEl = $("inspector-body");
    const actionsEl = $("inspector-actions");

    // 1. Bastion Hub
    if (id === "bastion:vauban-server") {
      iconEl.innerHTML = ICONS.bastion;
      titleEl.textContent = "vauban-server";
      subEl.textContent = "Control plane bastion";
      bodyEl.innerHTML =
        '<div class="kv-list">' +
        kvRowHTML("Agent transport", '<span class="status-chip status-cyan">TLS 1.3 mTLS</span>') +
        kvRowHTML("Connection model", "Outbound pull-only") +
        kvRowHTML(
          "Control mode",
          state.canDispatch
            ? '<span class="status-chip status-ok">Active control</span>'
            : '<span class="status-chip status-neutral">Offline signing</span>'
        ) +
        kvRowHTML("Host policies", "<strong>" + esc(state.policies.length) + "</strong>") +
        kvRowHTML("Connected fleet", "<strong>" + esc(state.agents.length) + "</strong>") +
        kvRowHTML("Revoked serials", "<strong>" + esc(state.revocations.length) + "</strong>") +
        "</div>";
      actionsEl.innerHTML =
        '<button type="button" class="btn btn-primary btn-compact" data-open-sheet="sheet-audit">Perimeter audit</button>' +
        '<button type="button" class="btn btn-secondary btn-compact" data-open-sheet="sheet-policy">Exposure policy</button>' +
        '<button type="button" class="btn btn-secondary btn-compact" data-jump-tab="pki">PKI &amp; CRL</button>';
      panel.classList.remove("hidden");
      return;
    }

    // 2. Sapper Auditor Node
    if (id.indexOf("sapper:") === 0) {
      const sap = topo.sappers.find(function (s) {
        return s.id === id;
      });
      if (!sap) {
        closeNodeInspector();
        return;
      }
      iconEl.innerHTML = ICONS.radar;
      titleEl.textContent = sap.agentId;
      subEl.textContent = sap.placeholder ? "Awaiting perimeter auditor" : "External sapper auditor";
      const leasedCount = state.jobs.filter(function (j) {
        return j.leased_by === sap.agentId;
      }).length;

      bodyEl.innerHTML =
        '<div class="kv-list">' +
        kvRowHTML("Telemetry source", sourceTagHTML("outside")) +
        kvRowHTML(
          "Status",
          sap.placeholder
            ? '<span class="status-chip status-neutral">Offline</span>'
            : sap.online
            ? '<span class="status-chip status-ok">Online</span>'
            : '<span class="status-chip status-neutral">' + esc(fmtRelativeAge(sap.lastSeenAt)) + "</span>"
        ) +
        kvRowHTML("Certificate role", "<code>role:sapper</code>") +
        kvRowHTML("Hostname", '<span class="mono">' + esc(sap.hostname || "—") + "</span>") +
        kvRowHTML("Audit reports", "<strong>" + esc(sap.reportsCount) + "</strong>") +
        kvRowHTML("Jobs handled", "<strong>" + esc(leasedCount) + "</strong>") +
        "</div>";
      actionsEl.innerHTML =
        '<button type="button" class="btn btn-primary btn-compact" data-open-sheet="sheet-audit">Perimeter audit</button>' +
        '<button type="button" class="btn btn-secondary btn-compact" data-jump-tab="posture">TLS &amp; headers</button>';
      panel.classList.remove("hidden");
      return;
    }

    // 3. Starfort Host Node
    if (id.indexOf("host:") === 0) {
      const host = topo.hosts.find(function (h) {
        return h.id === id;
      });
      if (!host) {
        closeNodeInspector();
        return;
      }
      iconEl.innerHTML = ICONS.server;
      titleEl.textContent = host.hostname;
      subEl.textContent = host.unmapped ? "Unmapped perimeter target" : host.agentId;

      const extStr = host.externalTargets.length ? host.externalTargets.join(", ") : host.hostname;
      const nonLoopPorts = host.ports
        .filter(function (p) {
          return p.kind !== "loopback";
        })
        .map(function (p) {
          return p.port;
        });
      const auditPortsCSV = (nonLoopPorts.length ? nonLoopPorts : [80, 443]).join(",");

      const portPills = host.ports.length
        ? '<div class="inspector-ports-list">' +
          host.ports
            .map(function (p) {
              return (
                '<button type="button" class="chip" data-select-node="' +
                esc("sat:" + host.agentId + ":" + p.port) +
                '"><span class="chip-dot ' +
                (p.kind === "exposure"
                  ? "dot-danger"
                  : p.kind === "drift"
                  ? "dot-warn"
                  : p.kind === "public"
                  ? "dot-ok"
                  : p.kind === "filtered"
                  ? "dot-cyan"
                  : "dot-muted") +
                '"></span><span>:' +
                esc(p.port) +
                "</span></button>"
              );
            })
            .join("") +
          "</div>"
        : "";

      const hostAttr = host.unmapped
        ? { mapped: false, agentId: "", hostname: "" }
        : { mapped: true, agentId: host.agentId, hostname: host.hostname };
      const hostSourceKind = host.unmapped
        ? "outside"
        : host.matchedReports.length > 0
        ? "diff"
        : "inside";

      const hostCaps = host.unmapped ? null : getHostCapabilities(host.agentId);
      const agentModeRow = host.unmapped
        ? ""
        : kvRowHTML(
            "Agent mode",
            !hostCaps
              ? '<span class="status-chip status-neutral">Not reported</span>'
              : hostCaps.read_only
              ? '<span class="status-chip status-neutral" title="Start starfort with -read-only=false to allow fixes">Read-only</span>'
              : '<span class="status-chip status-ok" title="starfort pulls and executes signed allowlisted orders">Active remediation</span>'
          );

      bodyEl.innerHTML =
        '<div class="kv-list">' +
        kvRowHTML("Attribution", machinePillHTML(hostAttr, "")) +
        kvRowHTML("Telemetry", sourceTagHTML(hostSourceKind)) +
        agentModeRow +
        kvRowHTML(
          "Posture",
          host.exposuresCount > 0
            ? '<span class="status-chip status-danger">' + esc(host.exposuresCount) + " exposed</span>"
            : host.driftsCount > 0
            ? '<span class="status-chip status-warn">' + esc(host.driftsCount) + " drift</span>"
            : '<span class="status-chip status-ok">Verified ' + esc(host.healthScore) + "%</span>"
        ) +
        kvRowHTML("System", esc(host.osSummary)) +
        (host.kernel ? kvRowHTML("Kernel", '<span class="mono">' + esc(host.kernel) + "</span>") : "") +
        kvRowHTML("Heartbeat", esc(fmtRelativeAge(host.lastSeenAt))) +
        kvRowHTML("External target", "<code>" + esc(extStr) + "</code>") +
        kvRowHTML(
          "Intended public",
          host.intendedPorts.length
            ? '<span class="mono">' + esc(host.intendedPorts.join(", ")) + "</span>"
            : '<span class="card-caption">None</span>'
        ) +
        "</div>" +
        (host.unmapped ? "" : hostInspectorAllowlistHTML(hostCaps)) +
        portPills;

      let btns = "";
      if (host.externalTargets.length > 0) {
        btns +=
          '<button type="button" class="btn btn-primary btn-compact quick-audit-host-btn" data-target="' +
          esc(host.externalTargets[0]) +
          '" data-ports="' +
          esc(auditPortsCSV) +
          '">Re-audit</button>';
      } else {
        btns +=
          '<button type="button" class="btn btn-primary btn-compact prefill-audit-btn" data-target="' +
          esc(host.hostname) +
          '" data-ports="' +
          esc(auditPortsCSV) +
          '">Perimeter audit</button>';
      }
      if (!host.unmapped) {
        btns +=
          '<button type="button" class="btn btn-secondary btn-compact edit-host-policy-btn" data-agent="' +
          esc(host.agentId) +
          '" data-targets="' +
          esc(host.externalTargets.join(",")) +
          '" data-ports="' +
          esc(host.intendedPorts.join(",")) +
          '">Edit policy</button>' +
          '<button type="button" class="btn btn-secondary btn-compact open-builder-btn" data-agent="' +
          esc(host.agentId) +
          '">' +
          (state.canDispatch ? "Open dispatcher" : "Open builder") +
          "</button>" +
          '<button type="button" class="btn btn-ghost btn-compact jump-inventory-btn" data-agent="' +
          esc(host.agentId) +
          '">View inventory</button>';
      } else {
        btns +=
          '<button type="button" class="btn btn-secondary btn-compact" data-open-sheet="sheet-policy">Map policy</button>';
      }
      actionsEl.innerHTML = btns;
      panel.classList.remove("hidden");
      return;
    }

    // 4. Loopback Summary Chip
    if (id.indexOf("loopback:") === 0) {
      const agentId = id.slice("loopback:".length);
      const host = topo.hosts.find(function (h) {
        return h.agentId === agentId;
      });
      if (!host) {
        closeNodeInspector();
        return;
      }
      const loops = host.ports.filter(function (p) {
        return p.kind === "loopback";
      });
      iconEl.innerHTML = ICONS.shieldOk;
      titleEl.textContent = host.hostname + " loopback";
      subEl.textContent = loops.length + " local-only sockets";
      bodyEl.innerHTML =
        '<div class="kv-list">' +
        loops
          .map(function (lp) {
            const bindStr = lp.internal
              .map(function (s) {
                return s.local_address + ":" + s.port + (s.process_name ? " (" + s.process_name + ")" : "");
              })
              .join(", ");
            return kvRowHTML("Port " + lp.port, '<span class="mono">' + esc(bindStr) + "</span>");
          })
          .join("") +
        "</div>";
      actionsEl.innerHTML =
        '<button type="button" class="btn btn-secondary btn-compact jump-inventory-btn" data-agent="' +
        esc(host.agentId) +
        '">View inventory</button>';
      panel.classList.remove("hidden");
      return;
    }

    // 5. Port Satellite Node
    if (id.indexOf("sat:") === 0) {
      const rest = id.slice(4);
      const sepIdx = rest.lastIndexOf(":");
      const agentId = rest.slice(0, sepIdx);
      const portNum = Number(rest.slice(sepIdx + 1));
      const host = topo.hosts.find(function (h) {
        return h.agentId === agentId;
      });
      const portObj =
        host &&
        host.ports.find(function (p) {
          return Number(p.port) === portNum;
        });
      if (!host || !portObj) {
        closeNodeInspector();
        return;
      }

      // Match active correlated findings on this host+port for plain-language error labels
      const portFindings = state.findings.filter(function (f) {
        return (
          f.status === "open" &&
          Number(f.port) === portNum &&
          ((!host.unmapped && f.agent_id === host.agentId) ||
            host.externalTargets.some(function (t) {
              return String(t).toLowerCase() === String(f.target_host || "").toLowerCase();
            }))
        );
      });
      const primaryIssue = portFindings.length > 0 ? describeFinding(portFindings[0]) : null;

      iconEl.innerHTML = primaryIssue
        ? primaryIssue.icon
        : portObj.kind === "exposure"
        ? ICONS.firewall
        : portObj.kind === "drift"
        ? ICONS.unlockWarn
        : ICONS.shieldOk;
      titleEl.textContent = host.hostname + ":" + portObj.port;
      subEl.textContent = primaryIssue ? primaryIssue.title : portObj.label;

      const binds = portObj.internal.length
        ? portObj.internal
            .map(function (s) {
              return s.protocol + " " + s.local_address + ":" + s.port;
            })
            .join(", ")
        : "Not listening internally";

      const probeSummary = portObj.external
        ? portObj.external.reachable
          ? "Reachable (" + (portObj.external.latencyMs || 0) + " ms)"
          : "Filtered / closed"
        : "Not probed";

      const satAttr = host.unmapped
        ? { mapped: false, agentId: "", hostname: "" }
        : { mapped: true, agentId: host.agentId, hostname: host.hostname };
      const satSource =
        portObj.internal.length > 0 && portObj.external
          ? "diff"
          : portObj.external
          ? "outside"
          : "inside";

      const preferredUnit = !host.unmapped ? getPreferredServiceUnit(host.agentId) : "nginx.service";
      const signCmd =
        !host.unmapped && SAFE_IDENT_RE.test(host.agentId)
          ? portObj.kind === "exposure"
            ? "vauban-ctl sign -key admin_ed25519.key -agent " +
              host.agentId +
              " -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port " +
              portObj.port +
              " -submit"
            : portObj.kind === "drift"
            ? "vauban-ctl sign -key admin_ed25519.key -agent " +
              host.agentId +
              " -action ACTION_RELOAD_SERVICE -unit " +
              preferredUnit +
              " -submit"
            : ""
          : "";

      const needsRemediation = portObj.kind === "exposure" || portObj.kind === "drift";
      const remBoxHTML = needsRemediation
        ? '<div class="inspector-section-box">' +
          remediationFlowHTML(portObj.kind === "exposure", !host.unmapped) +
          "</div>"
        : "";

      const driftListHTML =
        portFindings.length > 0
          ? kvRowHTML(
              "Detected issues",
              portFindings
                .map(function (pf) {
                  const d = describeFinding(pf);
                  return (
                    '<span class="status-chip ' +
                    (d.directFix ? "status-danger" : "status-warn") +
                    '" title="' +
                    esc(d.rawMeta) +
                    '">' +
                    esc(d.title) +
                    "</span>"
                  );
                })
                .join(" ")
            )
          : "";

      bodyEl.innerHTML =
        '<div class="kv-list">' +
        kvRowHTML("Machine", machinePillHTML(satAttr, "")) +
        kvRowHTML("Telemetry", sourceTagHTML(satSource)) +
        kvRowHTML(
          "State",
          '<span class="status-chip ' +
            portObj.chipClass +
            '">' +
            esc(primaryIssue ? primaryIssue.title : portObj.label) +
            "</span>"
        ) +
        driftListHTML +
        kvRowHTML("Inside · bind", '<span class="mono">' + esc(binds) + (portObj.processName ? " (" + esc(portObj.processName) + ")" : "") + "</span>") +
        kvRowHTML("Outside · probe", esc(probeSummary)) +
        kvRowHTML("Policy", portObj.isIntended ? "<code>intended_public</code>" : "<code>internal_only</code>") +
        "</div>" +
        remBoxHTML +
        (!state.canDispatch && signCmd ? '<pre class="code-preview">' + esc(signCmd) + "</pre>" : "");

      let actHTML = "";
      const fallbackExtTarget =
        (portObj.external && portObj.external.targetHost) ||
        (host.externalTargets.length ? host.externalTargets[0] : "");
      if (!host.unmapped && SAFE_IDENT_RE.test(host.agentId)) {
        if (portObj.kind === "exposure") {
          actHTML += exposureRemediationButtonsHTML(
            host.agentId,
            portObj.port,
            host.hostname,
            fallbackExtTarget,
            signCmd,
            true
          );
        } else if (portObj.kind === "drift") {
          actHTML += reloadRemediationButtonsHTML(host.agentId, portObj.port, host.hostname, signCmd);
        } else {
          actHTML +=
            '<button type="button" class="btn btn-secondary btn-compact open-builder-btn" data-agent="' +
            esc(host.agentId) +
            '" data-port="' +
            esc(portObj.port) +
            '">' +
            (state.canDispatch ? "Open dispatcher" : "Open builder") +
            "</button>";
        }
        actHTML +=
          '<button type="button" class="btn btn-ghost btn-compact edit-host-policy-btn" data-agent="' +
          esc(host.agentId) +
          '" data-targets="' +
          esc(host.externalTargets.join(",")) +
          '" data-ports="' +
          esc(host.intendedPorts.join(",")) +
          '">Edit policy</button>';
      } else {
        actHTML +=
          '<button type="button" class="btn btn-secondary btn-compact" data-open-sheet="sheet-policy">Map policy</button>';
      }
      if (host.externalTargets.length > 0) {
        actHTML +=
          '<button type="button" class="btn btn-ghost btn-compact quick-audit-host-btn" data-target="' +
          esc(host.externalTargets[0]) +
          '" data-ports="' +
          esc(portObj.port) +
          '">Re-audit</button>';
      }
      actionsEl.innerHTML = actHTML;
      panel.classList.remove("hidden");
    }
  }

  /* =========================================================================
   * Tabular Diff Matrix & Secondary Views
   * ========================================================================= */

  function renderTopologyMatrix(topo) {
    const root = $("topology-matrix-root");
    const cards = [];

    topo.hosts.forEach(function (host) {
      const visiblePorts = host.ports.filter(function (p) {
        return portMatchesFilters(p, host);
      });
      if (state.topologySearch.trim() && visiblePorts.length === 0) {
        const q = state.topologySearch.trim().toLowerCase();
        if (
          host.agentId.toLowerCase().indexOf(q) === -1 &&
          host.hostname.toLowerCase().indexOf(q) === -1
        ) {
          return;
        }
      }

      const rowsHTML = visiblePorts.length
        ? visiblePorts
            .map(function (p) {
              const binds = p.internal.length
                ? p.internal
                    .map(function (s) {
                      const cls = isLoopbackAddr(s.local_address) ? "status-neutral" : "status-cyan";
                      const proc = s.process_name ? " · " + s.process_name : "";
                      return (
                        '<span class="status-chip ' +
                        cls +
                        ' mono">' +
                        esc(s.protocol + " " + s.local_address + ":" + s.port + proc) +
                        "</span>"
                      );
                    })
                    .join(" ")
                : '<span class="card-caption">Not listening</span>';

              const extHTML = p.external
                ? p.external.reachable
                  ? '<span class="status-chip ' +
                    (p.isIntended ? "status-ok" : "status-danger") +
                    '">Reachable (' +
                    esc(p.external.latencyMs || 0) +
                    " ms)</span>"
                  : '<span class="status-chip status-neutral">Filtered</span>'
                : '<span class="card-caption">Unprobed</span>';

              let actionBtn = "";
              if (p.kind === "exposure" && !host.unmapped && SAFE_IDENT_RE.test(host.agentId)) {
                const cmd =
                  "vauban-ctl sign -key admin_ed25519.key -agent " +
                  host.agentId +
                  " -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port " +
                  p.port +
                  " -submit";
                const extTargetHint =
                  (p.external && p.external.targetHost) ||
                  (host.externalTargets.length ? host.externalTargets[0] : "");
                actionBtn =
                  '<div class="row-actions">' +
                  exposureRemediationButtonsHTML(
                    host.agentId,
                    p.port,
                    host.hostname,
                    extTargetHint,
                    cmd,
                    false
                  ) +
                  "</div>";
              }

              return (
                '<tr class="' +
                (p.kind === "exposure" ? "row-exposure" : "") +
                '">' +
                '<td class="mono"><strong>:' +
                esc(p.port) +
                "</strong></td>" +
                "<td>" +
                binds +
                "</td>" +
                "<td>" +
                (p.isIntended
                  ? '<span class="status-chip status-ok">Intended public</span>'
                  : '<span class="status-chip status-neutral">Internal only</span>') +
                "</td>" +
                "<td>" +
                extHTML +
                "</td>" +
                "<td><span class=\"status-chip " +
                p.chipClass +
                '">' +
                esc(p.label) +
                "</span></td>" +
                '<td class="cell-right">' +
                actionBtn +
                "</td>" +
                "</tr>"
              );
            })
            .join("")
        : '<tr><td colspan="6" class="empty-cell">No ports match the active filter.</td></tr>';

      const nonLoopPorts = host.ports
        .filter(function (p) {
          return p.kind !== "loopback";
        })
        .map(function (p) {
          return p.port;
        });

      cards.push(
        '<div class="card">' +
          '<div class="host-card-header">' +
          '<div class="host-title">' +
          (host.unmapped
            ? '<span class="machine-pill machine-pill-unmapped">' + ICONS.unmappedSm + "<span>Unmapped target</span></span>"
            : '<span class="machine-pill">' + ICONS.insideSm + "<span>" + esc(host.hostname) + "</span></span>") +
          (host.unmapped ? "<h3>" + esc(host.hostname) + "</h3>" : '<span class="card-caption mono">' + esc(host.agentId) + "</span>") +
          sourceTagHTML(host.unmapped ? "outside" : host.matchedReports.length > 0 ? "diff" : "inside") +
          '<span class="card-caption">' +
          esc(host.osSummary) +
          "</span>" +
          "</div>" +
          '<div class="host-actions">' +
          (!host.unmapped
            ? '<button type="button" class="btn btn-secondary btn-compact edit-host-policy-btn" data-agent="' +
              esc(host.agentId) +
              '" data-targets="' +
              esc(host.externalTargets.join(",")) +
              '" data-ports="' +
              esc(host.intendedPorts.join(",")) +
              '">Edit policy</button>'
            : '<button type="button" class="btn btn-secondary btn-compact" data-open-sheet="sheet-policy">Map policy</button>') +
          (host.externalTargets.length > 0
            ? '<button type="button" class="btn btn-primary btn-compact quick-audit-host-btn" data-target="' +
              esc(host.externalTargets[0]) +
              '" data-ports="' +
              esc((nonLoopPorts.length ? nonLoopPorts : [80, 443]).join(",")) +
              '">Re-audit</button>'
            : "") +
          "</div>" +
          "</div>" +
          '<div class="table-wrap"><table class="data-table">' +
          "<thead><tr><th>Port</th><th>Inside · starfort</th><th>Policy</th><th>Outside · sapper</th><th>Diff verdict</th><th class=\"cell-right\">Action</th></tr></thead>" +
          "<tbody>" +
          rowsHTML +
          "</tbody></table></div></div>"
      );
    });

    root.innerHTML =
      cards.length > 0
        ? cards.join("")
        : '<div class="card"><div class="empty-cell">' +
          (state.authenticated ? "No host telemetry matched." : "Sign in to inspect port diff telemetry.") +
          "</div></div>";

    // Fleet table
    const agentsTbody = $("agents-tbody");
    if (state.agents.length === 0) {
      agentsTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No mTLS agents connected yet.</td></tr>';
    } else {
      agentsTbody.innerHTML = state.agents
        .map(function (a) {
          const online = isAgentOnline(a.last_seen_at);
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(a.agent_id) +
            "</strong></td>" +
            '<td><span class="status-chip ' +
            (a.role === "role:starfort" ? "status-cyan" : "status-warn") +
            ' mono">' +
            esc(a.role) +
            "</span></td>" +
            '<td class="mono">' +
            esc(a.hostname || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(a.version || "—") +
            "</td>" +
            '<td><span class="status-chip ' +
            (online ? "status-ok" : "status-neutral") +
            '">' +
            esc(fmtRelativeAge(a.last_seen_at)) +
            "</span></td>" +
            "</tr>"
          );
        })
        .join("");
    }
  }

  function renderTopologyView() {
    const topo = buildTopologyData();
    renderSupervisionMap(topo);
    renderTopologyMatrix(topo);
  }

  function headerCellIcon(hc, headerName, optional) {
    if (hc && hc.present) {
      const tip = headerName + ": " + (hc.value || "present");
      return (
        '<span class="hdr-icon hdr-ok" title="' +
        esc(tip) +
        '" aria-label="' +
        esc(tip) +
        '">' +
        ICONS.check +
        "</span>"
      );
    }
    if (optional) {
      const optTip = headerName + ": not set (optional)";
      return (
        '<span class="hdr-icon hdr-opt" title="' +
        esc(optTip) +
        '" aria-label="' +
        esc(optTip) +
        '">' +
        ICONS.dash +
        "</span>"
      );
    }
    const missTip = headerName + ": missing";
    return (
      '<span class="hdr-icon hdr-miss" title="' +
      esc(missTip) +
      '" aria-label="' +
      esc(missTip) +
      '">' +
      ICONS.cross +
      "</span>"
    );
  }

  function expiryBarSVG(days, expired) {
    const clamped = expired || days <= 0 ? 0 : Math.min(90, days);
    const barW = Math.max(4, Math.round((clamped / 90) * 76));
    const fillCls =
      expired || days <= 14 ? "expiry-fill-danger" : days <= 30 ? "expiry-fill-warn" : "expiry-fill-ok";
    const label = expired || days <= 0 ? "Expired" : days + "d";

    return (
      '<div class="expiry-cell" title="' +
      esc(expired ? "Certificate expired" : days + " days until expiration") +
      '">' +
      '<svg width="76" height="6" viewBox="0 0 76 6" aria-hidden="true">' +
      '<rect class="expiry-track" x="0" y="0" width="76" height="6" rx="3" />' +
      '<rect class="' +
      fillCls +
      '" x="0" y="0" width="' +
      barW +
      '" height="6" rx="3" />' +
      "</svg>" +
      '<span class="mono">' +
      esc(label) +
      "</span>" +
      "</div>"
    );
  }

  function renderPostureView() {
    const tlsRows = [];
    const hdrRows = [];
    let tlsTotal = 0;
    let certIssues = 0;
    let hdrIssues = 0;
    let bannerLeaks = 0;

    state.reports.forEach(function (rep) {
      const repMachine = resolveMachineAttribution("", "", rep.target_host);
      const ownChip = rep.ownership_verified
        ? '<span class="status-chip status-ok" title="Verified via _vauban-verify DNS TXT">' +
          ICONS.shieldOk +
          "<span>DNS TXT</span></span>"
        : '<span class="status-chip status-neutral" title="Scoped IP allowlist">IP allowlist</span>';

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

        const sansTip = (tf.sans || []).length ? "SANs: " + tf.sans.join(", ") : tf.subject || "";
        const chainChip = tf.verified_chain
          ? '<span class="status-chip status-ok" title="Valid X.509 trust chain">' +
            ICONS.shieldOk +
            "<span>Trusted</span></span>"
          : '<span class="status-chip status-danger" title="Untrusted certificate chain">' +
            ICONS.unlockWarn +
            "<span>Untrusted / Weak TLS</span></span>";

        tlsRows.push(
          "<tr>" +
            "<td>" +
            machinePillHTML(repMachine, rep.target_host + ":" + tf.port) +
            "</td>" +
            "<td>" +
            ownChip +
            "</td>" +
            '<td><span class="status-chip ' +
            (tf.protocol_version === "TLS 1.3" ? "status-ok" : strongProto ? "status-cyan" : "status-danger") +
            '" title="' +
            esc(tf.cipher_suite || "") +
            '">' +
            esc(tf.protocol_version) +
            "</span></td>" +
            '<td class="mono" title="' +
            esc(sansTip) +
            '">' +
            esc(trunc(tf.subject || "—", 32)) +
            "</td>" +
            "<td>" +
            chainChip +
            "</td>" +
            '<td class="mono">' +
            esc(trunc(tf.issuer || "—", 28)) +
            "</td>" +
            "<td>" +
            expiryBarSVG(days, tf.expired) +
            "</td>" +
            "</tr>"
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

        const bannerChip = hf.server_banner_exposed
          ? '<span class="status-chip status-warn mono" title="Server version banner exposed">' +
            esc(hf.server_banner) +
            "</span>"
          : '<span class="status-chip status-ok">Hidden</span>';

        hdrRows.push(
          "<tr>" +
            "<td>" +
            machinePillHTML(repMachine, rep.target_host + ":" + hf.port) +
            "</td>" +
            '<td><span class="status-chip status-neutral mono">' +
            esc(hf.status_code) +
            "</span></td>" +
            '<td class="cell-center">' +
            headerCellIcon(hf.hsts, "Strict-Transport-Security", false) +
            "</td>" +
            '<td class="cell-center">' +
            headerCellIcon(hf.csp, "Content-Security-Policy", false) +
            "</td>" +
            '<td class="cell-center">' +
            headerCellIcon(hf.x_frame_options, "X-Frame-Options", false) +
            "</td>" +
            '<td class="cell-center">' +
            headerCellIcon(hf.x_content_type_options, "X-Content-Type-Options", false) +
            "</td>" +
            '<td class="cell-center">' +
            headerCellIcon(hf.referrer_policy, "Referrer-Policy", true) +
            "</td>" +
            "<td>" +
            bannerChip +
            "</td>" +
            "</tr>"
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
        : '<tr><td colspan="7" class="empty-cell">No TLS audits recorded yet.</td></tr>';

    $("headers-tbody").innerHTML =
      hdrRows.length > 0
        ? hdrRows.join("")
        : '<tr><td colspan="8" class="empty-cell">No HTTP header audits recorded yet.</td></tr>';

    const jobsTbody = $("jobs-tbody");
    if (state.jobs.length === 0) {
      jobsTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No audit jobs queued yet.</td></tr>';
    } else {
      jobsTbody.innerHTML = state.jobs
        .map(function (rec) {
          const jb = rec.job || {};
          const stClass =
            rec.status === "completed" ? "status-ok" : rec.status === "leased" ? "status-cyan" : "status-warn";
          const checks = ["TCP", jb.check_tls ? "TLS" : null, jb.check_http_headers ? "HTTP" : null]
            .filter(Boolean)
            .join(", ");
          const trigger = rec.triggered_by_task_id
            ? '<span class="status-chip status-cyan mono" title="Auto verification after signed remediation">' +
              esc(trunc(rec.triggered_by_task_id, 18)) +
              "</span>"
            : '<span class="card-caption">Manual</span>';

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
            "<td>" +
            esc(checks) +
            "</td>" +
            '<td><span class="status-chip ' +
            stClass +
            '">' +
            esc(rec.status) +
            "</span></td>" +
            '<td class="mono">' +
            esc(rec.leased_by || "—") +
            "</td>" +
            "<td>" +
            trigger +
            "</td>" +
            "</tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
   * Remediation View & Offline vauban-ctl sign Command Builder
   * ========================================================================= */

  function buildFindingCommand(f) {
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
    const unit = getPreferredServiceUnit(f.agent_id);
    return (
      "vauban-ctl sign -key admin_ed25519.key -agent " +
      f.agent_id +
      " -action ACTION_RELOAD_SERVICE -unit " +
      unit +
      " -submit"
    );
  }

  function computeBuilderCommand() {
    const agent = ($("bld-agent").value || "").trim();
    const action = $("bld-action").value;
    const keyPath = ($("bld-key-path").value || "admin_ed25519.key").trim();
    const delivery = $("bld-delivery").value;

    if (!SAFE_IDENT_RE.test(agent)) {
      return "# Enter a valid starfort agent ID (letters, digits, ., _, -)";
    }
    if (!SAFE_KEYPATH_RE.test(keyPath)) {
      return "# Enter a clean key file path without spaces or shell characters";
    }

    let flags = "";
    if (action === "ACTION_APPLY_FIREWALL_RULE") {
      const dir = $("bld-fw-dir").value === "outbound" ? "outbound" : "inbound";
      const dec = $("bld-fw-dec").value === "allow" ? "allow" : "deny";
      const proto = $("bld-fw-proto").value === "udp" ? "udp" : "tcp";
      const cidr = ($("bld-fw-cidr").value || "").trim();
      const port = parseInt(($("bld-fw-port").value || "").trim(), 10);
      if (!SAFE_CIDR_RE.test(cidr)) {
        return "# Enter a valid IPv4 or IPv6 CIDR (for example 0.0.0.0/0)";
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return "# Enter a valid TCP/UDP port (1-65535)";
      }
      flags =
        " -direction " + dir + " -decision " + dec + " -proto " + proto + " -cidr " + cidr + " -port " + port;
    } else if (action === "ACTION_RELOAD_SERVICE") {
      const unit = ($("bld-svc-unit").value || "").trim();
      if (!SAFE_UNIT_RE.test(unit)) {
        return "# Enter a valid systemd unit name (for example nginx.service)";
      }
      flags = " -unit " + unit;
    } else if (action === "ACTION_UPDATE_PACKAGE") {
      const pkg = ($("bld-pkg-name").value || "").trim();
      const ver = ($("bld-pkg-ver").value || "").trim();
      if (!SAFE_IDENT_RE.test(pkg) || !SAFE_PKG_VER_RE.test(ver)) {
        return "# Enter a valid package name and target version";
      }
      flags = " -package " + pkg + " -version " + ver;
    }

    const tail = delivery === "json" ? " -out signed-task.json" : " -submit";
    return "vauban-ctl sign -key " + keyPath + " -agent " + agent + " -action " + action + flags + tail;
  }

  function renderBuilderHostCaps() {
    const box = $("bld-host-caps");
    if (!box) {
      return;
    }
    const agent = ($("bld-agent").value || "").trim();
    if (!agent) {
      box.innerHTML = '<span class="cap-empty">Select a starfort host to inspect its local allowlist.</span>';
      return;
    }
    const inv = state.inventories.find(function (i) {
      return i.agent_id === agent;
    });
    if (!inv) {
      box.innerHTML =
        '<span class="cap-empty">No inventory received yet for <code>' + esc(agent) + "</code>.</span>";
      return;
    }
    const caps = getHostCapabilities(agent);
    if (!caps) {
      box.innerHTML =
        '<span class="status-chip status-neutral">Allowlist not reported</span>' +
        '<span class="cap-empty">Agent has not reported local remediation capabilities yet.</span>';
      return;
    }

    const activeAction = $("bld-action").value;
    const activePort = Number(($("bld-fw-port").value || "").trim());
    const activeUnit = ($("bld-svc-unit").value || "").trim();
    const activePkg = ($("bld-pkg-name").value || "").trim();

    const modeBadge = caps.read_only
      ? '<span class="status-chip status-neutral" title="Start starfort with -read-only=false to allow fixes">Host is read-only</span>'
      : '<span class="status-chip status-ok" title="starfort executes locally allowlisted signed orders">Active remediation' +
        (caps.firewall_backend ? " · " + esc(caps.firewall_backend) : "") +
        "</span>";

    const portsHTML = caps.allowed_firewall_ports.length
      ? caps.allowed_firewall_ports
          .map(function (p) {
            const isSel = activeAction === "ACTION_APPLY_FIREWALL_RULE" && activePort === p;
            return (
              '<button type="button" class="cap-chip' +
              (isSel ? " is-active" : "") +
              '" data-fill-port="' +
              esc(p) +
              '" title="Click to populate port ' +
              esc(p) +
              '">:' +
              esc(p) +
              "</button>"
            );
          })
          .join("")
      : '<span class="cap-empty">none</span>';

    const svcsHTML = caps.allowed_services.length
      ? caps.allowed_services
          .map(function (u) {
            const isSel = activeAction === "ACTION_RELOAD_SERVICE" && activeUnit === u;
            return (
              '<button type="button" class="cap-chip' +
              (isSel ? " is-active" : "") +
              '" data-fill-unit="' +
              esc(u) +
              '" title="Click to populate unit ' +
              esc(u) +
              '">' +
              esc(u) +
              "</button>"
            );
          })
          .join("")
      : '<span class="cap-empty">none</span>';

    const pkgsHTML = caps.allowed_packages.length
      ? caps.allowed_packages
          .map(function (pk) {
            const isSel = activeAction === "ACTION_UPDATE_PACKAGE" && activePkg === pk;
            return (
              '<button type="button" class="cap-chip' +
              (isSel ? " is-active" : "") +
              '" data-fill-pkg="' +
              esc(pk) +
              '" title="Click to populate package ' +
              esc(pk) +
              '">' +
              esc(pk) +
              "</button>"
            );
          })
          .join("")
      : '<span class="cap-empty">none</span>';

    box.innerHTML =
      modeBadge +
      '<span class="caps-group"><span class="caps-label">Ports</span>' +
      portsHTML +
      "</span>" +
      '<span class="caps-group"><span class="caps-label">Services</span>' +
      svcsHTML +
      "</span>" +
      '<span class="caps-group"><span class="caps-label">Packages</span>' +
      pkgsHTML +
      "</span>";
  }

  function updateBuilderPreview() {
    const action = $("bld-action").value;
    $("bld-params-firewall").classList.toggle("hidden", action !== "ACTION_APPLY_FIREWALL_RULE");
    $("bld-params-service").classList.toggle("hidden", action !== "ACTION_RELOAD_SERVICE");
    $("bld-params-package").classList.toggle("hidden", action !== "ACTION_UPDATE_PACKAGE");
    document.querySelectorAll("[data-builder-action]").forEach(function (tile) {
      tile.classList.toggle("active", tile.getAttribute("data-builder-action") === action);
    });
    renderBuilderHostCaps();
    $("bld-preview").textContent = computeBuilderCommand();
  }

  function loadIntoBuilder(opts) {
    if (opts.agent && SAFE_IDENT_RE.test(opts.agent)) {
      $("bld-agent").value = opts.agent;
      const svcInput = $("bld-svc-unit");
      if (!opts.unit && svcInput && (!svcInput.value || svcInput.value === "nginx.service")) {
        svcInput.value = getPreferredServiceUnit(opts.agent);
      }
    }
    if (opts.action) {
      $("bld-action").value = opts.action;
    }
    if (opts.port) {
      $("bld-fw-port").value = String(opts.port);
    }
    if (opts.unit && SAFE_UNIT_RE.test(opts.unit)) {
      $("bld-svc-unit").value = opts.unit;
    }
    updateBuilderPreview();
    switchTab("remediation");
    if (state.canDispatch && $("bld-dispatch-btn")) {
      $("bld-dispatch-btn").focus();
    } else {
      $("bld-copy-btn").focus();
    }
  }

  function renderRemediationView() {
    updateBuilderPreview();

    const filteredFindings = state.findings.filter(function (f) {
      if (state.findingFilter === "all") {
        return true;
      }
      return f.status === state.findingFilter;
    });

    const findingsTbody = $("findings-tbody");
    if (filteredFindings.length === 0) {
      findingsTbody.innerHTML =
        '<tr><td colspan="5" class="empty-cell">No ' +
        esc(state.findingFilter === "all" ? "" : state.findingFilter + " ") +
        "findings.</td></tr>";
    } else {
      findingsTbody.innerHTML = filteredFindings
        .map(function (f) {
          const desc = describeFinding(f);
          const isHigh = f.severity === "CRITICAL" || f.severity === "HIGH";
          const sevClass = isHigh ? "status-danger" : f.severity === "MEDIUM" ? "status-warn" : "status-neutral";
          const attr = resolveMachineAttribution(f.agent_id, f.hostname, f.target_host);

          const findingForCmd = Object.assign({}, f, { agent_id: attr.agentId });
          const cmd = buildFindingCommand(findingForCmd);

          let actionsHTML = "";
          if (f.status === "open") {
            if (attr.mapped && SAFE_IDENT_RE.test(attr.agentId)) {
              if (desc.directFix) {
                actionsHTML =
                  '<div class="row-actions">' +
                  exposureRemediationButtonsHTML(
                    attr.agentId,
                    f.port,
                    attr.hostname,
                    f.target_host,
                    cmd,
                    true
                  ) +
                  "</div>";
              } else {
                actionsHTML =
                  '<div class="row-actions">' +
                  reloadRemediationButtonsHTML(attr.agentId, f.port, attr.hostname, cmd) +
                  "</div>";
              }
            } else {
              actionsHTML =
                '<button type="button" class="btn btn-ghost btn-compact" data-open-sheet="sheet-policy">Map policy</button>';
            }
          }

          return (
            '<tr class="' +
            (f.status === "open" && desc.directFix ? "row-exposure" : "") +
            '">' +
            "<td>" +
            '<div class="issue-cell" title="' +
            esc(desc.rawMeta + (f.description ? " — " + f.description : "")) +
            '">' +
            '<span class="issue-icon ' +
            desc.toneClass +
            '">' +
            desc.icon +
            "</span>" +
            '<div class="issue-body">' +
            '<div class="issue-title-row">' +
            '<span class="issue-title">' +
            esc(desc.title) +
            "</span>" +
            '<span class="status-chip ' +
            sevClass +
            '">' +
            esc(f.severity) +
            "</span>" +
            sourceTagHTML(desc.source) +
            "</div>" +
            '<span class="issue-detail">' +
            esc(desc.summary) +
            "</span>" +
            "</div></div></td>" +
            "<td>" +
            machinePillHTML(attr, f.target_host + ":" + f.port) +
            "</td>" +
            "<td>" +
            remediationFlowHTML(desc.directFix, attr.mapped) +
            "</td>" +
            '<td><span class="status-chip ' +
            (f.status === "open" ? "status-danger" : "status-ok") +
            '">' +
            esc(f.status) +
            "</span></td>" +
            '<td class="cell-right">' +
            actionsHTML +
            "</td>" +
            "</tr>"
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
      tasksTbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No signed tasks submitted yet.</td></tr>';
    } else {
      tasksTbody.innerHTML = state.tasks
        .map(function (rec) {
          const tk = rec.task || {};
          const sigShort = tk.signature ? tk.signature.slice(0, 14) + "…" : "—";
          const p = tk.parameters || {};
          let paramText = "—";
          if (p.apply_firewall_rule) {
            const fw = p.apply_firewall_rule;
            paramText = fw.decision + " " + fw.direction + " " + fw.protocol + "/" + fw.port + " (" + fw.source_cidr + ")";
          } else if (p.reload_service) {
            paramText = p.reload_service.unit_name;
          } else if (p.update_package) {
            paramText = p.update_package.package_name + " " + p.update_package.target_version;
          }

          const stClass =
            rec.status === "succeeded"
              ? "status-ok"
              : rec.status === "failed"
              ? "status-danger"
              : rec.status === "queued"
              ? "status-warn"
              : "status-cyan";

          const linkedJob = jobsByTask[tk.task_id];
          const recheckHTML = linkedJob
            ? '<span class="status-chip ' +
              (linkedJob.status === "completed" ? "status-ok" : "status-cyan") +
              '">' +
              esc(linkedJob.status) +
              "</span>"
            : '<span class="card-caption">—</span>';

          const actInfo = describeCompiledAction(tk.action, p);
          const taskAttr = resolveMachineAttribution(tk.target_agent_id, "", "");

          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(tk.task_id) +
            "</strong></td>" +
            "<td>" +
            machinePillHTML(taskAttr, "") +
            "</td>" +
            '<td><span class="status-chip ' +
            actInfo.chipClass +
            '" title="' +
            esc(tk.action || "") +
            '">' +
            actInfo.icon +
            "<span>" +
            esc(actInfo.label) +
            "</span></span></td>" +
            '<td class="mono">' +
            esc(paramText) +
            "</td>" +
            '<td class="mono" title="Ed25519 signature: ' +
            esc(tk.signature || "") +
            '">' +
            esc(sigShort) +
            "</td>" +
            '<td><span class="status-chip ' +
            stClass +
            '" title="' +
            esc(rec.result_detail || "") +
            '">' +
            esc(rec.status) +
            "</span></td>" +
            "<td>" +
            recheckHTML +
            "</td>" +
            "</tr>"
          );
        })
        .join("");
    }
  }

  /* =========================================================================
   * Host Deep Inventory View
   * ========================================================================= */

  function renderInventoryView() {
    const sel = $("inventory-host-select");
    const summaryEl = $("inventory-host-summary");
    const sockTbody = $("inv-sockets-tbody");
    const svcTbody = $("inv-services-tbody");
    const pkgTbody = $("inv-packages-tbody");

    if (state.inventories.length === 0) {
      sel.innerHTML = '<option value="">No hosts</option>';
      summaryEl.innerHTML = "";
      $("inv-count-sockets").textContent = "0";
      $("inv-count-services").textContent = "0";
      $("inv-count-packages").textContent = "0";
      sockTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No host inventory snapshots received yet.</td></tr>';
      svcTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No services recorded.</td></tr>';
      pkgTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No packages recorded.</td></tr>';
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
        return (
          '<option value="' +
          esc(i.agent_id) +
          '"' +
          selected +
          ">" +
          esc(i.hostname + " (" + i.agent_id + ")") +
          "</option>"
        );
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

    $("inv-count-sockets").textContent = String(sockets.length);
    $("inv-count-services").textContent = String(units.length + containers.length);
    $("inv-count-packages").textContent = String(packages.length);

    summaryEl.innerHTML =
      '<div class="stat-tile"><span class="tile-icon metric-icon-cyan">' +
      ICONS.server +
      '</span><div><span class="tile-label">Host</span><strong class="tile-value mono">' +
      esc(inv.hostname) +
      '</strong><span class="tile-meta mono">' +
      esc(inv.agent_id) +
      "</span></div></div>" +
      '<div class="stat-tile"><span class="tile-icon metric-icon-emerald">' +
      ICONS.cpu +
      '</span><div><span class="tile-label">Operating system</span><strong class="tile-value">' +
      esc((os.distribution || os.family || "Linux") + (os.version ? " " + os.version : "")) +
      '</strong><span class="tile-meta">' +
      esc(os.architecture || "—") +
      "</span></div></div>" +
      '<div class="stat-tile"><span class="tile-icon metric-icon-neutral">' +
      ICONS.terminal +
      '</span><div><span class="tile-label">Kernel</span><strong class="tile-value mono">' +
      esc(trunc(os.kernel_version || "—", 22)) +
      '</strong><span class="tile-meta">Collected ' +
      esc(fmtRelativeAge(inv.collected_at)) +
      "</span></div></div>" +
      '<div class="stat-tile"><span class="tile-icon metric-icon-cyan">' +
      ICONS.box +
      '</span><div><span class="tile-label">Footprint</span><strong class="tile-value">' +
      esc(sockets.length) +
      ' sockets</strong><span class="tile-meta">' +
      esc(packages.length) +
      " packages · " +
      esc(units.length + containers.length) +
      " services</span></div></div>";

    const q = state.inventoryQuery.trim().toLowerCase();

    // Sockets table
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
        ? '<tr><td colspan="5" class="empty-cell">No sockets match search.</td></tr>'
        : filteredSockets
            .map(function (s) {
              const loop = isLoopbackAddr(s.local_address);
              const wild = s.local_address === "0.0.0.0" || s.local_address === "::";
              const scopeChip = loop
                ? '<span class="status-chip status-neutral">Loopback</span>'
                : wild
                ? '<span class="status-chip status-warn">All interfaces</span>'
                : '<span class="status-chip status-cyan">Interface</span>';
              return (
                "<tr>" +
                '<td><span class="status-chip status-cyan mono">' +
                esc(s.protocol) +
                "</span></td>" +
                '<td class="mono">' +
                esc(s.local_address) +
                "</td>" +
                '<td class="mono"><strong>:' +
                esc(s.port) +
                "</strong></td>" +
                "<td>" +
                scopeChip +
                "</td>" +
                '<td class="mono">' +
                esc(s.process_name ? s.process_name + (s.pid ? " (" + s.pid + ")" : "") : "—") +
                "</td>" +
                "</tr>"
              );
            })
            .join("");

    // Services & containers table
    const services = [];
    units.forEach(function (u) {
      services.push({
        name: u.name,
        state: u.active_state || "unknown",
        detail: u.sub_state || u.load_state || "—",
        runtime: "systemd",
      });
    });
    containers.forEach(function (c) {
      services.push({
        name: c.name,
        state: c.state || "running",
        detail: c.image || (c.id ? c.id.slice(0, 12) : "—"),
        runtime: c.runtime || "container",
      });
    });

    const filteredServices = services.filter(function (sv) {
      if (!q) {
        return true;
      }
      return (
        String(sv.name || "").toLowerCase().indexOf(q) !== -1 ||
        String(sv.detail || "").toLowerCase().indexOf(q) !== -1 ||
        String(sv.runtime || "").toLowerCase().indexOf(q) !== -1
      );
    });

    svcTbody.innerHTML =
      filteredServices.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No services or containers recorded.</td></tr>'
        : filteredServices
            .map(function (sv) {
              const ok = sv.state === "active" || sv.state === "running";
              return (
                "<tr>" +
                '<td class="mono"><strong>' +
                esc(sv.name) +
                "</strong></td>" +
                '<td><span class="status-chip ' +
                (ok ? "status-ok" : "status-neutral") +
                '">' +
                esc(sv.state) +
                "</span></td>" +
                '<td class="mono">' +
                esc(sv.detail) +
                "</td>" +
                '<td><span class="status-chip status-neutral">' +
                esc(sv.runtime) +
                "</span></td>" +
                "</tr>"
              );
            })
            .join("");

    // Packages table
    const filteredPkgs = packages
      .filter(function (p) {
        if (!q) {
          return true;
        }
        return (
          String(p.name || "").toLowerCase().indexOf(q) !== -1 ||
          String(p.version || "").toLowerCase().indexOf(q) !== -1 ||
          String(p.manager || "").toLowerCase().indexOf(q) !== -1
        );
      })
      .slice(0, 300);

    pkgTbody.innerHTML =
      filteredPkgs.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No packages match search.</td></tr>'
        : filteredPkgs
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
                '<td><span class="status-chip status-neutral">' +
                esc(p.manager || "pkg") +
                "</span></td>" +
                "</tr>"
              );
            })
            .join("");
  }

  /* =========================================================================
   * PKI & Revocations View
   * ========================================================================= */

  function renderPKIView() {
    $("pki-agents-count").textContent = state.agents.length + (state.agents.length === 1 ? " agent" : " agents");
    $("pki-crl-count").textContent = state.revocations.length + " revoked";

    const agentsTbody = $("pki-agents-tbody");
    if (state.agents.length === 0) {
      agentsTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No mTLS agent identities registered yet.</td></tr>';
    } else {
      agentsTbody.innerHTML = state.agents
        .map(function (a) {
          const online = isAgentOnline(a.last_seen_at);
          return (
            "<tr>" +
            '<td class="mono"><strong>' +
            esc(a.agent_id) +
            "</strong></td>" +
            '<td><span class="status-chip ' +
            (a.role === "role:starfort" ? "status-cyan" : "status-warn") +
            ' mono">' +
            esc(a.role) +
            "</span></td>" +
            '<td class="mono">' +
            esc(a.hostname || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(a.version || "—") +
            "</td>" +
            '<td class="mono">' +
            esc(fmtTime(a.registered_at)) +
            "</td>" +
            '<td><span class="status-chip ' +
            (online ? "status-ok" : "status-neutral") +
            '">' +
            esc(fmtRelativeAge(a.last_seen_at)) +
            "</span></td>" +
            "</tr>"
          );
        })
        .join("");
    }

    const revTbody = $("revocations-tbody");
    if (state.revocations.length === 0) {
      revTbody.innerHTML = '<tr><td colspan="3" class="empty-cell">No revoked certificate serials.</td></tr>';
    } else {
      revTbody.innerHTML = state.revocations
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
            "</td>" +
            "</tr>"
          );
        })
        .join("");
    }
  }

  function renderAllViews() {
    renderControlModeUI();
    renderKPIs();
    renderTopologyView();
    renderPostureView();
    renderRemediationView();
    renderInventoryView();
    renderPKIView();
  }

  /* =========================================================================
   * 1-Click Policy Approval, Active Remediation Dispatch & SSH Port 22 Guard
   * ========================================================================= */

  async function allowPortInPolicy(agentId, portRaw, hostLabel, fallbackTarget) {
    const port = Number(portRaw);
    if (!SAFE_IDENT_RE.test(String(agentId || "")) || !Number.isInteger(port) || port < 1 || port > 65535) {
      pushToast("Valid host agent and TCP port required", "error");
      return;
    }
    const existing = state.policies.find(function (p) {
      return p.agent_id === agentId;
    });
    const externalTargets = existing
      ? (existing.external_targets || []).slice()
      : fallbackTarget
      ? [String(fallbackTarget).trim()]
      : [];
    const portSet = new Set(
      ((existing && existing.intended_public_ports) || []).map(function (n) {
        return Number(n);
      })
    );
    portSet.add(port);
    const mergedPorts = Array.from(portSet)
      .filter(function (n) {
        return Number.isInteger(n) && n >= 1 && n <= 65535;
      })
      .sort(function (a, b) {
        return a - b;
      });

    try {
      await apiFetch("/api/v1/admin/policies", {
        method: "PUT",
        body: {
          agent_id: agentId,
          external_targets: externalTargets,
          intended_public_ports: mergedPorts,
        },
      });
      pushToast("Marked port " + port + " intended public on " + (hostLabel || agentId));
      await refreshAll();
    } catch (err) {
      pushToast(err.message, "error");
    }
  }

  function openSSHGuardModal(payload, hostLabel, toastPrefix) {
    state.pendingSSHBlock = {
      payload: payload,
      toastPrefix: toastPrefix || "Queued block order",
    };
    const fw = (payload.parameters && payload.parameters.apply_firewall_rule) || {};
    const protoLabel = String(fw.protocol || "tcp").toUpperCase();
    const dirLabel = String(fw.direction || "inbound");
    const descEl = $("ssh-guard-desc");
    if (descEl) {
      descEl.textContent =
        "Blocking " +
        dirLabel +
        " " +
        protoLabel +
        "/22 on " +
        (hostLabel || payload.target_agent_id) +
        " may immediately lock out SSH access unless an out-of-band console or management allow rule is active.";
    }
    const modal = $("ssh-guard-modal");
    if (modal) {
      modal.classList.remove("hidden");
    }
    const cancelBtn = $("ssh-guard-cancel-btn");
    if (cancelBtn) {
      cancelBtn.focus();
    }
  }

  function closeSSHGuardModal() {
    state.pendingSSHBlock = null;
    const modal = $("ssh-guard-modal");
    if (modal) {
      modal.classList.add("hidden");
    }
  }

  async function executeRemediationDispatch(payload, toastPrefix) {
    try {
      const res = await apiFetch("/api/v1/admin/remediations/dispatch", {
        method: "POST",
        body: payload,
      });
      const taskId = res.task_id || (res.task && res.task.task_id) || "signed-order";
      pushToast((toastPrefix || "Queued order") + " " + taskId + " for " + payload.target_agent_id);
      await refreshAll();
      return true;
    } catch (err) {
      pushToast(err.message, "error");
      return false;
    }
  }

  function dispatchRemediationWithGuards(payload, hostLabel, toastPrefix) {
    if (!state.canDispatch) {
      pushToast("Control plane is in offline signing mode", "error");
      return;
    }
    const fw = payload && payload.parameters && payload.parameters.apply_firewall_rule;
    if (
      payload.action === "ACTION_APPLY_FIREWALL_RULE" &&
      fw &&
      fw.decision === "deny" &&
      Number(fw.port) === 22
    ) {
      openSSHGuardModal(payload, hostLabel, toastPrefix);
      return;
    }
    executeRemediationDispatch(payload, toastPrefix);
  }

  function dispatchFromBuilder() {
    const agent = ($("bld-agent").value || "").trim();
    const action = $("bld-action").value;

    if (!SAFE_IDENT_RE.test(agent)) {
      pushToast("Enter a valid target starfort agent ID", "error");
      return;
    }

    if (action === "ACTION_APPLY_FIREWALL_RULE") {
      const dir = $("bld-fw-dir").value === "outbound" ? "outbound" : "inbound";
      const dec = $("bld-fw-dec").value === "allow" ? "allow" : "deny";
      const proto = $("bld-fw-proto").value === "udp" ? "udp" : "tcp";
      const cidr = ($("bld-fw-cidr").value || "").trim();
      const port = parseInt(($("bld-fw-port").value || "").trim(), 10);
      if (!SAFE_CIDR_RE.test(cidr)) {
        pushToast("Enter a valid canonical IPv4 or IPv6 CIDR", "error");
        return;
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        pushToast("Enter a valid TCP/UDP port (1-65535)", "error");
        return;
      }
      dispatchRemediationWithGuards(
        {
          target_agent_id: agent,
          action: "ACTION_APPLY_FIREWALL_RULE",
          parameters: {
            apply_firewall_rule: {
              direction: dir,
              decision: dec,
              protocol: proto,
              source_cidr: cidr,
              port: port,
            },
          },
          ttl_seconds: 300,
        },
        agent,
        dec === "deny" ? "Queued block order" : "Queued firewall order"
      );
      return;
    }

    if (action === "ACTION_RELOAD_SERVICE") {
      const unit = ($("bld-svc-unit").value || "").trim();
      if (!SAFE_UNIT_RE.test(unit)) {
        pushToast("Enter a valid systemd unit name", "error");
        return;
      }
      dispatchRemediationWithGuards(
        {
          target_agent_id: agent,
          action: "ACTION_RELOAD_SERVICE",
          parameters: {
            reload_service: {
              unit_name: unit,
            },
          },
          ttl_seconds: 300,
        },
        agent,
        "Queued reload order"
      );
      return;
    }

    if (action === "ACTION_UPDATE_PACKAGE") {
      const pkg = ($("bld-pkg-name").value || "").trim();
      const ver = ($("bld-pkg-ver").value || "").trim();
      if (!SAFE_IDENT_RE.test(pkg) || !SAFE_PKG_VER_RE.test(ver)) {
        pushToast("Enter a valid package name and target version", "error");
        return;
      }
      dispatchRemediationWithGuards(
        {
          target_agent_id: agent,
          action: "ACTION_UPDATE_PACKAGE",
          parameters: {
            update_package: {
              package_name: pkg,
              target_version: ver,
            },
          },
          ttl_seconds: 300,
        },
        agent,
        "Queued package order"
      );
    }
  }

  /* =========================================================================
   * Navigation, Sheets, Clipboard & Interactive Pointer Binding
   * ========================================================================= */

  function switchTab(target) {
    state.activeTab = target;
    document.querySelectorAll(".tab").forEach(function (b) {
      const active = b.getAttribute("data-tab") === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["topology", "posture", "remediation", "inventory", "pki"].forEach(function (v) {
      $("view-" + v).classList.toggle("hidden", v !== target);
    });
  }

  function setTopologyMode(mode) {
    state.topoMode = mode;
    document.querySelectorAll("[data-topo-mode]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-topo-mode") === mode);
    });
    $("topology-map-stage").classList.toggle("hidden", mode !== "map");
    $("topology-matrix-wrap").classList.toggle("hidden", mode !== "matrix");
  }

  function setInventorySubtab(subtab) {
    state.invTab = subtab;
    document.querySelectorAll("[data-inv-tab]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-inv-tab") === subtab);
    });
    ["sockets", "services", "packages"].forEach(function (k) {
      $("inv-panel-" + k).classList.toggle("hidden", k !== subtab);
    });
  }

  function openSheet(sheetId) {
    ["sheet-audit", "sheet-policy", "sheet-task"].forEach(function (id) {
      $(id).classList.toggle("hidden", id !== sheetId);
    });
    state.activeSheet = sheetId || "";
    $("sheet-backdrop").classList.toggle("hidden", !sheetId);
  }

  function closeAllSheets() {
    openSheet("");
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

  function copyCommandToClipboard(cmd) {
    if (!cmd || cmd.indexOf("#") === 0) {
      pushToast("Complete valid builder fields before copying", "error");
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(cmd).then(
        function () {
          pushToast("Copied command");
        },
        function () {
          window.prompt("Copy command:", cmd);
        }
      );
    } else {
      window.prompt("Copy command:", cmd);
    }
  }

  function setupMapPointerInteractions() {
    const svg = $("supervision-svg");
    let gesture = null;

    function clientToSvgPoint(clientX, clientY) {
      const rect = svg.getBoundingClientRect();
      const scaleX = SVG_VIEW_W / Math.max(1, rect.width);
      const scaleY = SVG_VIEW_H / Math.max(1, rect.height);
      return {
        x: (clientX - rect.left) * scaleX,
        y: (clientY - rect.top) * scaleY,
      };
    }

    svg.addEventListener("pointerdown", function (ev) {
      if (ev.button !== 0) {
        return;
      }
      const satEl = ev.target.closest(".sat-node");
      if (satEl) {
        const inspectId = satEl.getAttribute("data-inspect-id");
        if (inspectId) {
          selectMapNode(inspectId);
        }
        return;
      }

      const dragGroup = ev.target.closest("[data-drag-id]");
      const inspectGroup = ev.target.closest("[data-inspect-id]");
      const pt = clientToSvgPoint(ev.clientX, ev.clientY);

      if (dragGroup && state.currentGraph) {
        const dragId = dragGroup.getAttribute("data-drag-id");
        const targetModel =
          state.currentGraph.sappers.find(function (s) {
            return s.id === dragId;
          }) ||
          state.currentGraph.hosts.find(function (h) {
            return h.id === dragId;
          });
        if (targetModel) {
          gesture = {
            kind: "node",
            pointerId: ev.pointerId,
            el: dragGroup,
            dragId: dragId,
            inspectId: inspectGroup ? inspectGroup.getAttribute("data-inspect-id") : dragId,
            model: targetModel,
            startSvgX: pt.x,
            startSvgY: pt.y,
            origX: targetModel.x,
            origY: targetModel.y,
            moved: false,
          };
          svg.setPointerCapture(ev.pointerId);
          return;
        }
      }

      if (inspectGroup) {
        gesture = {
          kind: "click-only",
          pointerId: ev.pointerId,
          inspectId: inspectGroup.getAttribute("data-inspect-id"),
          startSvgX: pt.x,
          startSvgY: pt.y,
        };
        svg.setPointerCapture(ev.pointerId);
        return;
      }

      gesture = {
        kind: "pan",
        pointerId: ev.pointerId,
        startSvgX: pt.x,
        startSvgY: pt.y,
        origTx: state.mapTransform.x,
        origTy: state.mapTransform.y,
        moved: false,
      };
      svg.classList.add("is-panning");
      svg.setPointerCapture(ev.pointerId);
    });

    svg.addEventListener("pointermove", function (ev) {
      if (!gesture || ev.pointerId !== gesture.pointerId) {
        return;
      }
      const pt = clientToSvgPoint(ev.clientX, ev.clientY);
      const dxSvg = pt.x - gesture.startSvgX;
      const dySvg = pt.y - gesture.startSvgY;

      if (gesture.kind === "node") {
        if (!gesture.moved && Math.hypot(dxSvg, dySvg) < 4) {
          return;
        }
        gesture.moved = true;
        gesture.el.classList.add("is-dragging");
        const invScale = 1 / Math.max(0.2, state.mapTransform.scale);
        const nx = gesture.origX + dxSvg * invScale;
        const ny = gesture.origY + dySvg * invScale;
        gesture.model.x = nx;
        gesture.model.y = ny;
        state.nodePositions[gesture.dragId] = { x: nx, y: ny };
        gesture.el.setAttribute("transform", "translate(" + nx.toFixed(1) + ", " + ny.toFixed(1) + ")");
        updateConnectedEdgesDuringDrag(gesture.dragId);
      } else if (gesture.kind === "pan") {
        if (Math.hypot(dxSvg, dySvg) >= 3) {
          gesture.moved = true;
        }
        state.mapTransform.x = gesture.origTx + dxSvg;
        state.mapTransform.y = gesture.origTy + dySvg;
        applyViewportTransform();
      }
    });

    function finishGesture(ev) {
      if (!gesture || ev.pointerId !== gesture.pointerId) {
        return;
      }
      const finished = gesture;
      gesture = null;
      svg.classList.remove("is-panning");
      if (finished.el) {
        finished.el.classList.remove("is-dragging");
      }
      try {
        svg.releasePointerCapture(ev.pointerId);
      } catch (_) {
        // ignore if already released
      }

      if (finished.kind === "node" && !finished.moved && finished.inspectId) {
        selectMapNode(finished.inspectId);
      } else if (finished.kind === "click-only" && finished.inspectId) {
        selectMapNode(finished.inspectId);
      } else if (finished.kind === "pan" && !finished.moved && state.selectedNodeId) {
        closeNodeInspector();
      }
    }

    svg.addEventListener("pointerup", finishGesture);
    svg.addEventListener("pointercancel", finishGesture);

    // Smooth cursor-anchored wheel zoom
    svg.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        const pt = clientToSvgPoint(ev.clientX, ev.clientY);
        const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
        const oldScale = state.mapTransform.scale;
        const newScale = Math.min(2.4, Math.max(0.42, oldScale * factor));
        const worldX = (pt.x - state.mapTransform.x) / oldScale;
        const worldY = (pt.y - state.mapTransform.y) / oldScale;
        state.mapTransform.scale = newScale;
        state.mapTransform.x = pt.x - worldX * newScale;
        state.mapTransform.y = pt.y - worldY * newScale;
        applyViewportTransform();
      },
      { passive: false }
    );

    function zoomAroundCenter(factor) {
      const cx = SVG_VIEW_W / 2;
      const cy = SVG_VIEW_H / 2;
      const oldScale = state.mapTransform.scale;
      const newScale = Math.min(2.4, Math.max(0.42, oldScale * factor));
      const worldX = (cx - state.mapTransform.x) / oldScale;
      const worldY = (cy - state.mapTransform.y) / oldScale;
      state.mapTransform.scale = newScale;
      state.mapTransform.x = cx - worldX * newScale;
      state.mapTransform.y = cy - worldY * newScale;
      applyViewportTransform();
    }

    $("map-zoom-in-btn").addEventListener("click", function () {
      zoomAroundCenter(1.22);
    });
    $("map-zoom-out-btn").addEventListener("click", function () {
      zoomAroundCenter(1 / 1.22);
    });
    $("map-fit-btn").addEventListener("click", function () {
      state.nodePositions = {};
      const topo = buildTopologyData();
      renderSupervisionMap(topo);
      fitMapToGraph(state.currentGraph);
    });
  }

  function setupEvents() {
    state.token = (window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "").trim();

    // Sign-in modal
    $("auth-toggle-vis").addEventListener("click", function () {
      const inp = $("auth-token-field");
      inp.type = inp.type === "password" ? "text" : "password";
    });

    $("auth-login-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const candidate = ($("auth-token-field").value || "").trim();
      if (!candidate) {
        showAuthModal("Enter a bearer token");
        return;
      }
      const btn = $("auth-submit-btn");
      btn.disabled = true;
      btn.textContent = "Unlocking…";
      try {
        const ok = await refreshAll(candidate, false);
        if (ok) {
          $("auth-token-field").value = "";
          pushToast("Console unlocked");
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Unlock console";
      }
    });

    $("lock-session-btn").addEventListener("click", function () {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      state.token = "";
      state.authenticated = false;
      state.controlMode = "offline";
      state.canDispatch = false;
      state.agents = [];
      state.inventories = [];
      state.policies = [];
      state.jobs = [];
      state.reports = [];
      state.findings = [];
      state.tasks = [];
      state.revocations = [];
      closeSSHGuardModal();
      closeNodeInspector();
      closeAllSheets();
      $("conn-badge").className = "status-chip status-neutral";
      $("conn-badge-text").textContent = "Locked";
      renderAllViews();
      showAuthModal("");
    });

    $("refresh-btn").addEventListener("click", function () {
      refreshAll(undefined, true);
    });

    $("mobile-actions-btn").addEventListener("click", function () {
      $("topbar-quick-actions").classList.toggle("is-open");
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

    // Primary navigation tabs
    document.querySelectorAll(".tab").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    // Topology [Map | Matrix] switch
    $("topology-mode-switch").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-topo-mode]");
      if (btn) {
        setTopologyMode(btn.getAttribute("data-topo-mode"));
      }
    });

    // Topology port filter chips & live search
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

    $("topology-search").addEventListener("input", function (ev) {
      state.topologySearch = ev.target.value || "";
      renderTopologyView();
    });

    $("close-inspector-btn").addEventListener("click", function () {
      closeNodeInspector();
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

    // Offline Sign Command Builder inputs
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
      "bld-delivery",
    ].forEach(function (id) {
      const el = $(id);
      if (el) {
        el.addEventListener("input", updateBuilderPreview);
        el.addEventListener("change", updateBuilderPreview);
      }
    });

    $("bld-agent").addEventListener("change", function () {
      const ag = ($("bld-agent").value || "").trim();
      const caps = getHostCapabilities(ag);
      const svcInput = $("bld-svc-unit");
      if (
        caps &&
        caps.allowed_services.length > 0 &&
        svcInput &&
        (!svcInput.value ||
          svcInput.value === "nginx.service" ||
          caps.allowed_services.indexOf(svcInput.value) === -1)
      ) {
        svcInput.value = caps.allowed_services[0];
      }
      updateBuilderPreview();
    });

    $("bld-copy-btn").addEventListener("click", function () {
      copyCommandToClipboard(computeBuilderCommand());
    });

    $("bld-dispatch-btn").addEventListener("click", function () {
      dispatchFromBuilder();
    });

    $("bld-host-caps").addEventListener("click", function (ev) {
      const portChip = ev.target.closest("[data-fill-port]");
      if (portChip) {
        $("bld-action").value = "ACTION_APPLY_FIREWALL_RULE";
        $("bld-fw-port").value = portChip.getAttribute("data-fill-port") || "";
        updateBuilderPreview();
        return;
      }
      const unitChip = ev.target.closest("[data-fill-unit]");
      if (unitChip) {
        $("bld-action").value = "ACTION_RELOAD_SERVICE";
        $("bld-svc-unit").value = unitChip.getAttribute("data-fill-unit") || "";
        updateBuilderPreview();
        return;
      }
      const pkgChip = ev.target.closest("[data-fill-pkg]");
      if (pkgChip) {
        $("bld-action").value = "ACTION_UPDATE_PACKAGE";
        $("bld-pkg-name").value = pkgChip.getAttribute("data-fill-pkg") || "";
        updateBuilderPreview();
      }
    });

    $("ssh-guard-cancel-btn").addEventListener("click", function () {
      closeSSHGuardModal();
    });

    $("ssh-guard-confirm-btn").addEventListener("click", function () {
      const pending = state.pendingSSHBlock;
      closeSSHGuardModal();
      if (pending && pending.payload) {
        executeRemediationDispatch(pending.payload, pending.toastPrefix);
      }
    });

    // 3-Action Starfort Allowlist visual key tiles
    $("starfort-actions-key").addEventListener("click", function (ev) {
      const tile = ev.target.closest("[data-builder-action]");
      if (!tile) {
        return;
      }
      $("bld-action").value = tile.getAttribute("data-builder-action");
      updateBuilderPreview();
    });

    // Inventory host selector, subtabs & search
    $("inventory-host-select").addEventListener("change", function (ev) {
      state.selectedInventoryAgent = ev.target.value;
      renderInventoryView();
    });
    $("inventory-subtabs").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-inv-tab]");
      if (btn) {
        setInventorySubtab(btn.getAttribute("data-inv-tab"));
      }
    });
    $("inventory-pkg-filter").addEventListener("input", function (ev) {
      state.inventoryQuery = ev.target.value || "";
      renderInventoryView();
    });

    // Topbar sheet triggers & backdrop
    $("open-audit-sheet-btn").addEventListener("click", function () {
      openSheet("sheet-audit");
      $("job-target").focus();
    });
    $("open-policy-sheet-btn").addEventListener("click", function () {
      openSheet("sheet-policy");
      $("pol-agent").focus();
    });
    $("open-task-sheet-btn").addEventListener("click", function () {
      openSheet("sheet-task");
      $("signed-task-json").focus();
    });
    $("sheet-backdrop").addEventListener("click", closeAllSheets);
    document.querySelectorAll("[data-close-sheet]").forEach(function (btn) {
      btn.addEventListener("click", closeAllSheets);
    });

    // Delegated actions across Inspector, Matrix, Findings & Empty state
    document.body.addEventListener("click", async function (ev) {
      const openSheetBtn = ev.target.closest("[data-open-sheet]");
      if (openSheetBtn) {
        openSheet(openSheetBtn.getAttribute("data-open-sheet"));
        return;
      }

      const jumpTabBtn = ev.target.closest("[data-jump-tab]");
      if (jumpTabBtn) {
        switchTab(jumpTabBtn.getAttribute("data-jump-tab"));
        return;
      }

      const selNodeBtn = ev.target.closest("[data-select-node]");
      if (selNodeBtn) {
        selectMapNode(selNodeBtn.getAttribute("data-select-node"));
        return;
      }

      const copyBtn = ev.target.closest(".copy-cmd-btn");
      if (copyBtn) {
        copyCommandToClipboard(copyBtn.getAttribute("data-cmd") || "");
        return;
      }

      const builderBtn = ev.target.closest(".open-builder-btn");
      if (builderBtn) {
        loadIntoBuilder({
          agent: builderBtn.getAttribute("data-agent") || "",
          port: builderBtn.getAttribute("data-port") || "",
          unit: builderBtn.getAttribute("data-unit") || "",
          action: builderBtn.getAttribute("data-action") || "",
        });
        return;
      }

      const allowPolBtn = ev.target.closest(".allow-policy-btn");
      if (allowPolBtn) {
        await allowPortInPolicy(
          allowPolBtn.getAttribute("data-agent") || "",
          allowPolBtn.getAttribute("data-port") || "",
          allowPolBtn.getAttribute("data-host") || "",
          allowPolBtn.getAttribute("data-target") || ""
        );
        return;
      }

      const blockNowBtn = ev.target.closest(".dispatch-block-port-btn");
      if (blockNowBtn) {
        const agentId = blockNowBtn.getAttribute("data-agent") || "";
        const port = parseInt(blockNowBtn.getAttribute("data-port") || "", 10);
        const hostLabel = blockNowBtn.getAttribute("data-host") || agentId;
        if (!SAFE_IDENT_RE.test(agentId) || !Number.isInteger(port) || port < 1 || port > 65535) {
          pushToast("Invalid target agent or port", "error");
          return;
        }
        dispatchRemediationWithGuards(
          {
            target_agent_id: agentId,
            action: "ACTION_APPLY_FIREWALL_RULE",
            parameters: {
              apply_firewall_rule: {
                direction: "inbound",
                decision: "deny",
                protocol: "tcp",
                source_cidr: "0.0.0.0/0",
                port: port,
              },
            },
            ttl_seconds: 300,
          },
          hostLabel,
          "Queued block order"
        );
        return;
      }

      const reloadNowBtn = ev.target.closest(".dispatch-reload-unit-btn");
      if (reloadNowBtn) {
        const agentId = reloadNowBtn.getAttribute("data-agent") || "";
        const unitName = reloadNowBtn.getAttribute("data-unit") || "";
        const hostLabel = reloadNowBtn.getAttribute("data-host") || agentId;
        if (!SAFE_IDENT_RE.test(agentId) || !SAFE_UNIT_RE.test(unitName)) {
          pushToast("Invalid target agent or systemd unit", "error");
          return;
        }
        dispatchRemediationWithGuards(
          {
            target_agent_id: agentId,
            action: "ACTION_RELOAD_SERVICE",
            parameters: {
              reload_service: {
                unit_name: unitName,
              },
            },
            ttl_seconds: 300,
          },
          hostLabel,
          "Queued reload order"
        );
        return;
      }

      const jumpInvBtn = ev.target.closest(".jump-inventory-btn");
      if (jumpInvBtn) {
        const ag = jumpInvBtn.getAttribute("data-agent") || "";
        if (ag) {
          state.selectedInventoryAgent = ag;
          renderInventoryView();
        }
        switchTab("inventory");
        return;
      }

      const editPolBtn = ev.target.closest(".edit-host-policy-btn");
      if (editPolBtn) {
        $("pol-agent").value = editPolBtn.getAttribute("data-agent") || "";
        $("pol-targets").value = editPolBtn.getAttribute("data-targets") || "";
        $("pol-ports").value = editPolBtn.getAttribute("data-ports") || "";
        openSheet("sheet-policy");
        $("pol-ports").focus();
        return;
      }

      const prefillAuditBtn = ev.target.closest(".prefill-audit-btn");
      if (prefillAuditBtn) {
        $("job-target").value = prefillAuditBtn.getAttribute("data-target") || "";
        $("job-ports").value = prefillAuditBtn.getAttribute("data-ports") || "80,443";
        openSheet("sheet-audit");
        $("job-target").focus();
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
          pushToast("Queued audit for " + target);
          await refreshAll();
        } catch (err) {
          pushToast(err.message, "error");
        }
      }
    });

    // Form: Queue Perimeter Audit
    $("enqueue-job-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const target = $("job-target").value.trim();
        const ports = parsePortsCSV($("job-ports").value);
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
        pushToast("Queued audit for " + target);
        await refreshAll();
      } catch (err) {
        pushToast(err.message, "error");
      }
    });

    // Form: Save Exposure Policy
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
        closeAllSheets();
        pushToast("Saved policy for " + agentId);
        await refreshAll();
      } catch (err) {
        pushToast(err.message, "error");
      }
    });

    // Form: Submit Offline-Signed Task JSON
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
        closeAllSheets();
        switchTab("remediation");
        pushToast("Queued signed task " + (parsed.task_id || ""));
        await refreshAll();
      } catch (err) {
        pushToast(err.message, "error");
      }
    });

    // Form: Revoke Certificate Serial
    $("revoke-cert-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (!$("revoke-confirm-check").checked) {
        pushToast("Confirm revocation before submitting", "error");
        return;
      }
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
        $("revoke-confirm-check").checked = false;
        pushToast("Revoked serial " + trunc(serial, 16));
        await refreshAll();
      } catch (err) {
        pushToast(err.message, "error");
      }
    });

    // Keyboard shortcuts: '/' search, 'r' sync, 'Esc' close
    document.addEventListener("keydown", function (ev) {
      const tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
      const inEditable = tag === "input" || tag === "textarea" || tag === "select";

      if (ev.key === "Escape") {
        if (state.pendingSSHBlock) {
          closeSSHGuardModal();
          return;
        }
        if (state.activeSheet) {
          closeAllSheets();
          return;
        }
        if (state.selectedNodeId) {
          closeNodeInspector();
          return;
        }
        if (inEditable && ev.target.blur) {
          ev.target.blur();
        }
        return;
      }

      if (inEditable || !state.authenticated || ev.metaKey || ev.ctrlKey || ev.altKey) {
        return;
      }

      if (ev.key === "/") {
        ev.preventDefault();
        if (state.activeTab === "inventory") {
          $("inventory-pkg-filter").focus();
        } else {
          if (state.activeTab !== "topology") {
            switchTab("topology");
          }
          $("topology-search").focus();
        }
      } else if (ev.key === "r" || ev.key === "R") {
        ev.preventDefault();
        refreshAll(undefined, true);
      }
    });

    setupMapPointerInteractions();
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
