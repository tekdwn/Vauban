/* Vauban console. Same-origin only, strict CSP: no inline styles, no external assets. */
(function () {
  "use strict";

  /* ---------------------------------------------------------------- *
   * Constants
   * ---------------------------------------------------------------- */

  const TOKEN_KEY = "vauban_admin_bearer_token";
  const LAYOUT_KEY = "vauban_canvas_layout";
  const API = "/api/v1/admin";
  const API_STATUS = "/api/v1/admin/status";
  const API_DISPATCH = "/api/v1/admin/remediations/dispatch";
  const API_EVENTS = "/api/v1/admin/events";

  const FIREWALL = "ACTION_APPLY_FIREWALL_RULE";
  const RELOAD = "ACTION_RELOAD_SERVICE";
  const UPDATE = "ACTION_UPDATE_PACKAGE";
  const REVOKE = "ACTION_REVOKE_FIREWALL_RULE";
  const MANAGE = "ACTION_MANAGE_SERVICE";
  const K8S_RESTART = "ACTION_K8S_ROLLOUT_RESTART";
  const K8S_SCALE = "ACTION_K8S_SCALE_WORKLOAD";
  const K8S_NETPOL = "ACTION_K8S_APPLY_NETWORK_POLICY";

  const STARFORT = "role:starfort";
  const SAPPER = "role:sapper";

  // Mirrors pkg/protocol/validation.go so a copied command is always shell-safe.
  const RE_IDENT = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;
  const RE_UNIT = /^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}\.(service|socket|timer|target|mount|path)$/;
  const RE_PKG = /^[a-zA-Z0-9]([a-zA-Z0-9.+_-]{0,125}[a-zA-Z0-9])?$/;
  const RE_VER = /^[0-9]([a-zA-Z0-9.+:~_-]{0,61}[a-zA-Z0-9])?$/;
  const RE_CIDR = /^[0-9a-fA-F:.]+\/[0-9]{1,3}$/;
  const RE_KEYPATH = /^[a-zA-Z0-9._/][a-zA-Z0-9._/-]{0,127}$/;
  const RE_K8S_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
  const RE_LABEL_KEY = /^[a-zA-Z0-9]([a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])?$/;
  const RE_LABEL_VALUE = /^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$/;
  const RE_SSH_UNIT = /^sshd?(@[^.]*)?\.(service|socket)$/;
  const RE_TARGET = /^[a-zA-Z0-9:]([a-zA-Z0-9.:-]{0,251}[a-zA-Z0-9:])?$/;

  const MAX_PORTS = 64;
  const ONLINE_WINDOW_MS = 90000; // agents poll every 30s with 20% jitter
  const STALE_PULL_MS = 15 * 60000;
  const DAY = 86400000;
  const VIEWS = ["topology", "findings", "campaigns", "posture", "remediation", "automation", "enroll", "access"];

  const ICON_PATHS = {
    logo: '<path d="M2.5 4.5h5.2L12 14.6l4.3-10.1h5.2L14.5 20.5h-5z"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    shield: '<path d="M12 21.5s7.5-3.5 7.5-9.5V5.5L12 2.5 4.5 5.5V12c0 6 7.5 9.5 7.5 9.5z"/>',
    shieldcheck: '<path d="M12 21.5s7.5-3.5 7.5-9.5V5.5L12 2.5 4.5 5.5V12c0 6 7.5 9.5 7.5 9.5z"/><path d="m8.8 11.8 2.3 2.3 4.2-4.4"/>',
    radar: '<path d="M19 5a10 10 0 1 0 2.7 5"/><path d="M15.5 8.5a5 5 0 1 0 1.4 2.5"/><path d="m12 12 7-7"/><circle cx="12" cy="12" r="1"/>',
    globe: '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c3 3 3.8 6 3.8 9.5s-.8 6.5-3.8 9.5c-3-3-3.8-6-3.8-9.5S9 5.5 12 2.5z"/>',
    check: '<path d="m5 12.5 4.5 4.5L19 7"/>',
    close: '<path d="m6 6 12 12M18 6 6 18"/>',
    minus: '<path d="M5 12h14"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    alert: '<path d="M12 9.5v4M12 17h.01"/><path d="M10.3 4 2 18.3A2 2 0 0 0 3.7 21.3h16.6a2 2 0 0 0 1.7-3L13.7 4a2 2 0 0 0-3.4 0z"/>',
    drift: '<path d="M12 7v6M12 16.5h.01"/><circle cx="12" cy="12" r="9.5"/>',
    local: '<path d="M4 11.5 12 4.5l8 7V19a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 19z"/>',
    unprobed: '<circle cx="12" cy="12" r="9" stroke-dasharray="3.5 3.5"/>',
    cert: '<rect x="3" y="4" width="18" height="12.5" rx="2"/><path d="M7 8.5h7M7 12h4"/><circle cx="16.5" cy="15.5" r="2.5"/><path d="m15 17.5-.5 4 2-1 2 1-.5-4"/>',
    unlock: '<rect x="4.5" y="11" width="15" height="10" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 7.7-1.5"/>',
    lock: '<rect x="4.5" y="11" width="15" height="10" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/>',
    headers: '<path d="M4 6h16M4 12h9M4 18h6"/><path d="m16 15 4 4M20 15l-4 4"/>',
    wall: '<rect x="3" y="4.5" width="18" height="15" rx="1.5"/><path d="M3 9.5h18M3 14.5h18M9 4.5v5M15 9.5v5M9 14.5v5"/>',
    reload: '<path d="M20.5 12a8.5 8.5 0 1 1-2.6-6.1"/><path d="M20.5 3.5v4.7h-4.7"/>',
    box: '<path d="m12 2.5 8.5 4.7v9.6L12 21.5l-8.5-4.7V7.2z"/><path d="m3.7 7.3 8.3 4.7 8.3-4.7M12 12v9.3"/>',
    bolt: '<path d="M13 2.5 4.5 13.5H11l-1 8 8.5-11H12z"/>',
    copy: '<rect x="9" y="9" width="11.5" height="11.5" rx="2"/><path d="M5.5 15H5a1.5 1.5 0 0 1-1.5-1.5V5A1.5 1.5 0 0 1 5 3.5h8.5A1.5 1.5 0 0 1 15 5v.5"/>',
    send: '<path d="M21 3 10.5 13.5M21 3l-6.5 18-4-7.5L3 9.5z"/>',
    upload: '<path d="M12 15.5V4M7.5 8.5 12 4l4.5 4.5M4 15.5V19a1.5 1.5 0 0 0 1.5 1.5h13A1.5 1.5 0 0 0 20 19v-3.5"/>',
    edit: '<path d="M4 20h4.5L20 8.5 15.5 4 4 15.5z"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20.5 20.5-4.5-4.5"/>',
    eye: '<path d="M1.5 12S5.5 5 12 5s10.5 7 10.5 7-4 7-10.5 7S1.5 12 1.5 12z"/><circle cx="12" cy="12" r="3"/>',
    signout: '<path d="M9.5 20.5H5A1.5 1.5 0 0 1 3.5 19V5A1.5 1.5 0 0 1 5 3.5h4.5M16 16.5l4.5-4.5L16 7.5M20.5 12H9.5"/>',
    fit: '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
    layout: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
    canvas: '<rect x="3" y="4" width="7" height="6" rx="1.5"/><rect x="14" y="14" width="7" height="6" rx="1.5"/><path d="M10 7h4.5A2.5 2.5 0 0 1 17 9.5V14"/>',
    table: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9.5h18M9.5 9.5V20"/>',
    activity: '<path d="M2.5 12H7l3-8 4.5 16 2.5-8h4.5"/>',
    chevron: '<path d="m6 15 6-6 6 6"/>',
    caret: '<path d="m6 9 6 6 6-6"/>',
    target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.5"/><path d="M12 1.5V6M12 18v4.5M1.5 12H6M18 12h4.5"/>',
    repeat: '<path d="M4 11.5V10a4 4 0 0 1 4-4h12M16.5 2.5 20 6l-3.5 3.5"/><path d="M20 12.5V14a4 4 0 0 1-4 4H4M7.5 21.5 4 18l3.5-3.5"/>',
    undo: '<path d="M8.5 14.5 3.5 9.5l5-5"/><path d="M3.5 9.5h11a5.5 5.5 0 0 1 0 11H11"/>',
    power: '<path d="M12 3v8.5"/><path d="M17.5 6.5a8 8 0 1 1-11 0"/>',
    play: '<path d="M7 4.5v15l12-7.5z"/>',
    terminal: '<rect x="2.5" y="4" width="19" height="16" rx="2"/><path d="m6.5 9 3 3-3 3M12.5 15.5h5"/>',
    file: '<path d="M14 2.5H6.5A1.5 1.5 0 0 0 5 4v16a1.5 1.5 0 0 0 1.5 1.5h11A1.5 1.5 0 0 0 19 20V7.5z"/><path d="M14 2.5v5h5"/>',
    cookie: '<path d="M21 12.5A9 9 0 1 1 11.5 3a4 4 0 0 0 4.5 5 4 4 0 0 0 5 4.5z"/><path d="M8.5 10h.01M9 15.5h.01M14.5 15h.01"/>',
    download: '<path d="M12 4v11.5M7.5 11l4.5 4.5 4.5-4.5M4 19.5h16"/>',
    bell: '<path d="M18 9a6 6 0 1 0-12 0c0 6-2.5 7.5-2.5 7.5h17S18 15 18 9z"/><path d="M10 20.5a2.3 2.3 0 0 0 4 0"/>',
    trash: '<path d="M4 6.5h16M9.5 6V3.5h5V6M6 6.5l1 14h10l1-14M10 10.5v6M14 10.5v6"/>',
    clock: '<circle cx="12" cy="12" r="9.5"/><path d="M12 6.5V12l3.5 2"/>',
    map: '<path d="M10 13.5a4.5 4.5 0 0 0 6.5.5l3-3A4.5 4.5 0 0 0 13 4.5L11.5 6"/><path d="M14 10.5a4.5 4.5 0 0 0-6.5-.5l-3 3A4.5 4.5 0 0 0 11 19.5l1.5-1.5"/>',
  };

  Object.assign(ICON_PATHS, {
    enroll: '<path d="M13 20H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h14"/><rect x="3" y="4" width="18" height="9" rx="2"/><path d="M7 8.5h.01M11 8.5h6M7 16.5h.01M18.5 15.5v6M15.5 18.5h6"/>',
    helm: '<circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="1.5"/><path d="M12 2v8.5M12 13.5V22M2 12h8.5M13.5 12H22M4.9 4.9l6 6M13.1 13.1l6 6M19.1 4.9l-6 6M10.9 13.1l-6 6"/>',
    scale: '<path d="M4 6.5h9M18.5 6.5H20M4 17.5h1.5M11 17.5h9"/><circle cx="15.75" cy="6.5" r="2.75"/><circle cx="8.25" cy="17.5" r="2.75"/>',
  });

  // How each port verdict is named and drawn everywhere in the console.
  const PORT_KINDS = {
    exposure: { tone: "rose", icon: "alert", label: "Exposed", rank: 0 },
    drift: { tone: "amber", icon: "drift", label: "Drift", rank: 1 },
    public: { tone: "emerald", icon: "check", label: "Allowed", rank: 2 },
    filtered: { tone: "sky", icon: "shield", label: "Shielded", rank: 3 },
    unprobed: { tone: "muted", icon: "unprobed", label: "Not probed", rank: 4 },
    loopback: { tone: "muted", icon: "local", label: "Local only", rank: 5 },
  };

  /* ---------------------------------------------------------------- *
   * State
   * ---------------------------------------------------------------- */

  function emptyData() {
    return { agents: [], inventories: [], policies: [], jobs: [], reports: [], findings: [], tasks: [], revocations: [], campaigns: [], schedules: [], webhooks: [], enroll_tokens: [] };
  }

  // Newer collections: a server without them answers 404, which must not break the sync.
  const OPTIONAL = ["campaigns", "schedules", "webhooks", "enroll_tokens"];
  // Collections whose path or field is not simply their name.
  const SOURCES = { enroll_tokens: { path: "enroll/tokens", field: "tokens" } };

  // Enrollment can also be switched off on a server that knows about it. Losing that one
  // page must not take the rest of the console down.
  function isMissing(name, status) {
    return OPTIONAL.indexOf(name) !== -1 && (status === 404 || (name === "enroll_tokens" && (status === 501 || status === 503)));
  }

  function newEnroll() {
    return { platform: "linux", role: STARFORT, readOnly: true, usesTouched: false };
  }

  const state = {
    token: "",
    authed: false,
    loaded: false,
    epoch: 0,
    canDispatch: false,
    syncError: "",
    lastSync: 0,
    lastTry: 0,
    data: emptyData(),
    unsupported: new Set(),
    model: null,
    view: "topology",
    archMode: "canvas",
    portFilter: "all",
    findingFilter: "open",
    findingQuery: "",
    selected: "",
    inspTab: "ports",
    invTab: "sockets",
    invQuery: "",
    focusPort: "",
    policyDraft: null,
    trayOpen: false,
    pendingGuard: null,
    busy: new Set(),
    bldAction: FIREWALL,
    bldOp: "restart",
    playbook: "perimeter_exposure_drill",
    openCampaigns: new Set(),
    history: new Map(), // target -> { loading, error, reports }
    events: [],
    note: null,
    pendingConfirm: null,
    editSchedule: "",
    allUnits: false,
    searchIndex: 0,
    searchHits: [],
    k8sQuery: "",
    enroll: newEnroll(),
    issued: null, // the token just created: { token, command, copied, joined: [{ id, at }] }
  };

  const canvas = {
    positions: loadPositions(),
    nodes: new Map(),
    edges: new Map(),
    transform: { x: 0, y: 0, k: 1 },
    touched: false,
    signature: "",
    vertical: false,
    hovered: "",
    drag: null,
    pointers: new Map(),
    pinch: null,
    suppressClick: false,
    tween: 0,
  };

  /* ---------------------------------------------------------------- *
   * HTML helpers: every interpolated value goes through esc() unless
   * it is already an escaped Raw fragment.
   * ---------------------------------------------------------------- */

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    return String(val === null || val === undefined ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  class Raw {
    constructor(s) {
      this.s = s;
    }
  }

  function toHTML(v) {
    if (v === null || v === undefined || v === false || v === true) {
      return "";
    }
    if (v instanceof Raw) {
      return v.s;
    }
    if (Array.isArray(v)) {
      return v.map(toHTML).join("");
    }
    return esc(v);
  }

  function h(strings, ...vals) {
    let out = strings[0];
    vals.forEach(function (v, i) {
      out += toHTML(v) + strings[i + 1];
    });
    return new Raw(out);
  }

  function icon(name) {
    return new Raw('<svg class="i" viewBox="0 0 24 24" aria-hidden="true">' + (ICON_PATHS[name] || "") + "</svg>");
  }

  // Re-renders only when markup changed, keeping keyboard focus and caret in place.
  const rendered = new WeakMap();
  const quiet = { on: false, skipped: false };

  function holdsSelection(el) {
    const s = window.getSelection();
    return Boolean(s && s.rangeCount && !s.isCollapsed && s.getRangeAt(0).intersectsNode(el));
  }

  // For updates nobody asked for: text the operator has selected stays put until they let go.
  function quietly(fn) {
    quiet.on = true;
    try {
      fn();
    } finally {
      quiet.on = false;
    }
  }

  function renderQuietly() {
    quietly(render);
  }

  function setHTML(el, raw) {
    const html = toHTML(raw);
    if (!el || rendered.get(el) === html) {
      return;
    }
    if (quiet.on && holdsSelection(el)) {
      quiet.skipped = true;
      return;
    }
    const scrolled = Array.from(el.querySelectorAll(".table-wrap"), function (w) {
      return w.scrollLeft;
    });
    const active = document.activeElement;
    let key = "";
    let caret = null;
    if (active && el.contains(active)) {
      key = active.id ? "#" + active.id : active.getAttribute("data-fk") || "";
      if (active.id && typeof active.selectionStart === "number") {
        caret = [active.selectionStart, active.selectionEnd];
      }
    }
    el.innerHTML = html;
    rendered.set(el, html);
    initCustomSelects(el);
    if (scrolled.some(Boolean)) {
      el.querySelectorAll(".table-wrap").forEach(function (w, i) {
        w.scrollLeft = scrolled[i] || 0;
      });
    }
    if (key) {
      const next = key.charAt(0) === "#" ? $(key.slice(1)) : findByKey(el, key);
      if (next) {
        next.focus({ preventScroll: true });
        if (caret) {
          next.setSelectionRange(caret[0], caret[1]);
        }
      }
    }
  }

  function findByKey(root, key) {
    return Array.from(root.querySelectorAll("[data-fk]")).find(function (n) {
      return n.getAttribute("data-fk") === key;
    });
  }

  function setText(el, text) {
    if (el && el.textContent !== text) {
      el.textContent = text;
    }
  }

  function setAttr(el, name, value) {
    if (el.getAttribute(name) !== String(value)) {
      el.setAttribute(name, String(value));
    }
  }

  function plural(n, one, many) {
    return n + " " + (n === 1 ? one : many || one + "s");
  }

  function lower(s) {
    return String(s || "").trim().toLowerCase();
  }

  function timeOf(iso) {
    const t = iso ? new Date(iso).getTime() : NaN;
    // Go's zero time marshals as year 1.
    return Number.isNaN(t) || t < 0 ? 0 : t;
  }

  function ageText(ts) {
    const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (sec < 60) return sec + "s ago";
    if (sec < 3600) return Math.floor(sec / 60) + "m ago";
    if (sec < 86400) return Math.floor(sec / 3600) + "h ago";
    return Math.floor(sec / 86400) + "d ago";
  }

  // Text is filled in by tickAges() so cached markup does not change every second.
  function ago(iso) {
    const ts = timeOf(iso);
    if (!ts) {
      return h`<span class="ago">never</span>`;
    }
    return h`<time class="ago" data-ago="${ts}" title="${new Date(ts).toLocaleString()}"></time>`;
  }

  function untilText(ts) {
    const sec = Math.floor((ts - Date.now()) / 1000);
    if (sec <= 0) return "due now";
    if (sec < 60) return "in " + sec + "s";
    if (sec < 3600) return "in " + Math.ceil(sec / 60) + "m";
    if (sec < 86400) return "in " + Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m";
    return "in " + Math.floor(sec / 86400) + "d";
  }

  function until(iso, done) {
    const ts = timeOf(iso);
    return ts ? h`<time class="ago" data-until="${ts}" ${done ? h`data-done="${done}"` : ""} title="${new Date(ts).toLocaleString()}"></time>` : h`<span class="ago">not planned</span>`;
  }

  function tickAges() {
    document.querySelectorAll("[data-until]").forEach(function (el) {
      const ts = Number(el.getAttribute("data-until"));
      setText(el, ts <= Date.now() && attr(el, "done") ? attr(el, "done") : untilText(ts));
    });
    document.querySelectorAll("[data-ago]").forEach(function (el) {
      setText(el, ageText(Number(el.getAttribute("data-ago"))));
    });
  }

  function isOnline(iso) {
    const ts = timeOf(iso);
    return ts > 0 && Date.now() - ts <= ONLINE_WINDOW_MS;
  }

  function isLoopback(addr) {
    const a = String(addr || "");
    return a === "::1" || a.indexOf("127.") === 0 || a.indexOf("::ffff:127.") === 0;
  }

  function isWildcard(addr) {
    return addr === "0.0.0.0" || addr === "::" || addr === "*" || !addr;
  }

  function badge(tone, text, title, ico) {
    return h`<span class="badge tone-${tone}" ${title ? h`title="${title}"` : ""}>${ico ? icon(ico) : ""}${text}</span>`;
  }

  function dot(online) {
    return h`<span class="dot ${online ? "dot-emerald is-pulsing" : "dot-muted"}" title="${online ? "Online" : "Offline"}"></span>`;
  }

  function empty(ico, title, text, action) {
    return h`<div class="empty">${icon(ico)}<b>${title}</b><p>${text}</p>${action || ""}</div>`;
  }

  /* ---------------------------------------------------------------- *
   * Dropdowns: every <select> stays in the page as the source of truth,
   * hidden behind a trigger and a listbox the console can draw itself.
   * Focus never leaves the trigger; aria-activedescendant marks the row.
   * ---------------------------------------------------------------- */

  const cselects = new WeakMap(); // select -> { sel, wrap, trigger, menu, active, activeValue }
  const typeahead = { text: "", at: 0 };
  const nativeValue = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  let openMenu = null;
  let cselectCount = 0;

  function newEl(tag, className, attrs) {
    const el = document.createElement(tag);
    el.className = className;
    Object.keys(attrs).forEach(function (k) {
      el.setAttribute(k, attrs[k]);
    });
    return el;
  }

  function initCustomSelects(root) {
    root.querySelectorAll("select").forEach(function (sel) {
      if (!cselects.has(sel)) {
        enhanceSelect(sel);
      }
    });
  }

  function enhanceSelect(sel) {
    const id = sel.id || "cselect-" + ++cselectCount;
    const label = sel.labels[0];
    const caption = label && (label.querySelector("span") || label);
    if (caption && !caption.id) {
      caption.id = id + "-label";
    }
    const name = caption ? { "aria-labelledby": caption.id } : { "aria-label": sel.getAttribute("aria-label") || "" };
    const wrap = newEl("div", "cselect", {});
    const trigger = newEl("button", "input cselect-trigger", Object.assign({ type: "button", id: id + "-trigger", role: "combobox", "aria-haspopup": "listbox", "aria-expanded": "false", "aria-controls": id + "-menu" }, name));
    const menu = newEl("div", "cselect-menu", Object.assign({ id: id + "-menu", role: "listbox" }, name));
    const c = { sel: sel, wrap: wrap, trigger: trigger, menu: menu, active: -1, activeValue: null };
    menu.hidden = true;
    sel.before(wrap);
    wrap.append(sel, trigger, menu);
    sel.classList.add("sr-only");
    sel.tabIndex = -1;
    sel.setAttribute("aria-hidden", "true");
    cselects.set(sel, c);

    // Scripts set sel.value directly and that fires no event, so the setter redraws the trigger.
    Object.defineProperty(sel, "value", {
      configurable: true,
      get: function () {
        return nativeValue.get.call(sel);
      },
      set: function (v) {
        nativeValue.set.call(sel, v);
        syncCustomSelect(sel);
      },
    });
    const refresh = function () {
      syncCustomSelect(sel);
    };
    new MutationObserver(refresh).observe(sel, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["disabled", "label", "value", "selected"] });
    sel.addEventListener("change", refresh);
    // The label and scripts still focus the select: pass it on.
    sel.addEventListener("focus", function () {
      trigger.focus({ preventScroll: true });
    });

    trigger.addEventListener("click", function () {
      if (openMenu === c) {
        closeSelect();
      } else {
        openSelect(c);
      }
    });
    trigger.addEventListener("keydown", function (ev) {
      selectKey(c, ev);
    });
    trigger.addEventListener("keyup", function (ev) {
      if (ev.key === " ") {
        ev.preventDefault(); // Firefox clicks the button on release even when keydown was handled
      }
    });
    trigger.addEventListener("blur", function () {
      if (openMenu === c) {
        closeSelect();
      }
    });
    menu.addEventListener("mousedown", function (ev) {
      ev.preventDefault(); // keeps focus on the trigger
    });
    menu.addEventListener("pointermove", function (ev) {
      const row = ev.target.closest("[role=option]");
      if (row && row.getAttribute("aria-disabled") !== "true") {
        setActive(c, Number(attr(row, "index")), false);
      }
    });
    menu.addEventListener("click", function (ev) {
      ev.preventDefault(); // the menu sits inside the field's label
      const row = ev.target.closest("[role=option]");
      if (row) {
        chooseOption(c, Number(attr(row, "index")));
      }
    });
    syncCustomSelect(sel);
  }

  // "name · detail" reads as a name with a quiet monospace hint.
  function optionFace(text) {
    const cut = text.indexOf(" · ");
    return cut === -1 ? h`<span class="cselect-name">${text}</span>` : h`<span class="cselect-name">${text.slice(0, cut)}</span> <span class="cselect-sub">${text.slice(cut + 3)}</span>`;
  }

  // The way out of a list ("Custom host / IP…") is set apart from the choices above it.
  function isSpecial(o) {
    return o.value === "" || o.value === "__custom__";
  }

  // Redraws trigger and menu from the select. Safe to call at any time, even while open.
  function syncCustomSelect(sel) {
    const c = cselects.get(sel);
    if (!c) {
      return;
    }
    const options = Array.from(sel.options);
    const chosen = options[sel.selectedIndex];
    setHTML(c.trigger, h`<span class="cselect-value">${chosen ? optionFace(chosen.label) : ""}</span><span class="cselect-chevron">${icon("caret")}</span>`);
    c.trigger.disabled = sel.disabled;
    setHTML(
      c.menu,
      options.map(function (o, i) {
        return h`${i > 0 && isSpecial(o) ? h`<div class="cselect-sep" role="presentation"></div>` : ""}<div id="${c.menu.id}-${i}" class="cselect-option" role="option" data-index="${i}" aria-selected="${String(o === chosen)}" ${optionOff(o) ? h`aria-disabled="true"` : ""}><span class="cselect-text">${optionFace(o.label)}</span>${icon("check")}</div>`;
      })
    );
    if (openMenu !== c) {
      return;
    }
    if (sel.disabled || !options.length) {
      closeSelect();
    } else {
      // Options can change under an open menu; stay on the same choice where it still exists.
      const same = options.findIndex(function (o) {
        return o.value === c.activeValue;
      });
      setActive(c, same === -1 ? sel.selectedIndex : same, false);
    }
  }

  function setActive(c, index, reveal) {
    const rows = c.menu.querySelectorAll("[role=option]");
    rows.forEach(function (row, i) {
      row.classList.toggle("is-active", i === index);
    });
    c.active = index;
    c.activeValue = rows[index] ? c.sel.options[index].value : null;
    if (!rows[index]) {
      c.trigger.removeAttribute("aria-activedescendant");
      return;
    }
    setAttr(c.trigger, "aria-activedescendant", rows[index].id);
    if (reveal) {
      rows[index].scrollIntoView({ block: "nearest" });
    }
  }

  // The part of the page the menu can show in: the viewport less every scrolling ancestor's edge.
  function visibleSpan(el) {
    let top = 0;
    let bottom = window.innerHeight;
    for (let p = el.parentElement; p; p = p.parentElement) {
      if (window.getComputedStyle(p).overflowY !== "visible") {
        const r = p.getBoundingClientRect();
        top = Math.max(top, r.top);
        bottom = Math.min(bottom, r.bottom);
      }
    }
    return { top: top, bottom: bottom };
  }

  function openSelect(c) {
    if (c.sel.disabled || !c.sel.options.length) {
      return;
    }
    closeSelect();
    openMenu = c;
    typeahead.text = "";
    c.trigger.focus({ preventScroll: true }); // Safari does not focus a clicked button
    c.menu.hidden = false;
    const span = visibleSpan(c.wrap);
    const at = c.trigger.getBoundingClientRect();
    const need = c.menu.offsetHeight + 14; // the gap to the trigger and some air
    const below = span.bottom - at.bottom >= need;
    c.menu.classList.toggle("is-up", !below && at.top - span.top >= need);
    c.wrap.classList.add("is-open");
    setAttr(c.trigger, "aria-expanded", "true");
    if (!below) {
      c.menu.scrollIntoView({ block: "nearest" }); // fits neither way: bring it into view instead
    }
    setActive(c, c.sel.selectedIndex, true);
  }

  function closeSelect() {
    const c = openMenu;
    if (!c) {
      return;
    }
    openMenu = null;
    c.menu.hidden = true;
    c.wrap.classList.remove("is-open");
    setAttr(c.trigger, "aria-expanded", "false");
    setActive(c, -1, false);
  }

  function optionOff(o) {
    return !o || o.disabled || (o.parentElement.localName === "optgroup" && o.parentElement.disabled);
  }

  // Picking the current choice again changes nothing, exactly like a native select.
  function chooseOption(c, index) {
    if (optionOff(c.sel.options[index])) {
      return;
    }
    const changed = index !== c.sel.selectedIndex;
    closeSelect();
    c.trigger.focus({ preventScroll: true });
    if (changed) {
      c.sel.selectedIndex = index;
      syncCustomSelect(c.sel);
      c.sel.dispatchEvent(new Event("input", { bubbles: true })); // browsers send both, and forms listen for either
      c.sel.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }

  // First enabled option from index on, walking by step.
  function enabledFrom(c, index, step) {
    const options = c.sel.options;
    let i = index;
    while (i >= 0 && i < options.length && optionOff(options[i])) {
      i += step;
    }
    return i >= 0 && i < options.length ? i : c.active;
  }

  function typeTo(c, key) {
    const now = Date.now();
    typeahead.text = (now - typeahead.at > 600 ? "" : typeahead.text) + key.toLowerCase();
    typeahead.at = now;
    const options = Array.from(c.sel.options);
    // One letter steps through its matches, a longer word narrows from where it is.
    const from = c.active + (typeahead.text.length === 1 ? 1 : 0);
    for (let n = 0; n < options.length; n++) {
      const i = (from + n) % options.length;
      if (!optionOff(options[i]) && lower(options[i].label).indexOf(typeahead.text) === 0) {
        setActive(c, i, true);
        return;
      }
    }
  }

  function selectKey(c, ev) {
    if (ev.ctrlKey || ev.metaKey) {
      return;
    }
    const open = openMenu === c;
    const last = c.sel.options.length - 1;
    const letter = ev.key.length === 1 && ev.key !== " " && !ev.altKey;
    if (ev.key === "Tab") {
      closeSelect(); // and let focus move on
      return;
    }
    if (ev.key === "Escape" && !open) {
      return; // belongs to the dialog or the page
    }
    if (letter) {
      if (!open) {
        openSelect(c);
      }
      typeTo(c, ev.key);
    } else if (["Enter", " ", "ArrowDown", "ArrowUp"].indexOf(ev.key) !== -1 && !open) {
      openSelect(c);
    } else if (ev.key === "Escape") {
      closeSelect();
    } else if (ev.key === "Enter" || ev.key === " ") {
      chooseOption(c, c.active);
    } else if (ev.key === "ArrowDown") {
      setActive(c, enabledFrom(c, c.active + 1, 1), true);
    } else if (ev.key === "ArrowUp") {
      setActive(c, enabledFrom(c, c.active - 1, -1), true);
    } else if (ev.key === "Home" && open) {
      setActive(c, enabledFrom(c, 0, 1), true);
    } else if (ev.key === "End" && open) {
      setActive(c, enabledFrom(c, last, -1), true);
    } else {
      return;
    }
    // Handled here: an enclosing dialog must not close, nor a page shortcut fire.
    ev.preventDefault();
    ev.stopPropagation();
  }

  function bindSelects() {
    initCustomSelects(document);
    document.addEventListener(
      "pointerdown",
      function (ev) {
        if (openMenu && !openMenu.wrap.contains(ev.target)) {
          closeSelect();
        }
      },
      true
    );
    // "close" and "reset" say nothing to the select itself.
    document.addEventListener("close", closeSelect, true);
    document.addEventListener("reset", function (ev) {
      window.setTimeout(function () {
        ev.target.querySelectorAll("select").forEach(syncCustomSelect);
      }, 0);
    });
    window.addEventListener("resize", closeSelect);
  }

  /* ---------------------------------------------------------------- *
   * API
   * ---------------------------------------------------------------- */

  async function api(path, options) {
    const opts = options || {};
    const headers = { Accept: "application/json", Authorization: "Bearer " + (opts.token || state.token) };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
    });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text.slice(0, 300) };
    }
    if (!resp.ok) {
      const err = new Error((data && data.error) || "Request failed (" + resp.status + ")");
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  let syncing = null;

  // Joins a sync already running unless the caller needs data newer than its own write.
  function sync(opts) {
    const o = opts || {};
    if (syncing && !o.fresh) {
      return syncing;
    }
    const run = (syncing || Promise.resolve()).then(function () {
      return doSync(o.token);
    });
    syncing = run;
    run.finally(function () {
      if (syncing === run) {
        syncing = null;
      }
    });
    return run;
  }

  // Never rejects: failures are shown to the operator and reported as false.
  async function doSync(candidate) {
    const token = candidate || state.token;
    const epoch = state.epoch;
    if (!token) {
      return false;
    }
    $("sync-btn").classList.add("is-busy");
    state.lastTry = Date.now();
    try {
      const names = Object.keys(emptyData());
      const missing = new Set();
      const all = await Promise.all(
        [api(API_STATUS, { token: token })].concat(
          names.map(function (n) {
            return api(API + "/" + (SOURCES[n] ? SOURCES[n].path : n), { token: token }).catch(function (err) {
              if (isMissing(n, err.status)) {
                missing.add(n);
                return {};
              }
              throw err;
            });
          })
        )
      );
      if (epoch !== state.epoch) {
        return false; // signed out while the request was in flight
      }
      state.unsupported = missing;
      state.canDispatch = all[0].can_dispatch_remediations === true;
      names.forEach(function (n, i) {
        const list = all[i + 1][SOURCES[n] ? SOURCES[n].field : n];
        state.data[n] = Array.isArray(list) ? list : [];
      });
      state.token = token;
      state.authed = true;
      state.loaded = true;
      state.lastSync = Date.now();
      if (state.syncError) {
        state.syncError = "";
        toast("Connection restored");
      }
      window.sessionStorage.setItem(TOKEN_KEY, token);
      state.model = buildModel();
      if (!$("auth-gate").hidden) {
        showGate(false);
      }
      renderQuietly();
      if (stream.status === "off") {
        openStream();
      }
      return true;
    } catch (err) {
      if (epoch !== state.epoch) {
        return false;
      }
      if (err.status === 401 || err.status === 403) {
        const badToken = /bearer token/i.test(err.message);
        signOut(badToken ? "That token was not accepted. Check it and try again." : err.message);
        return false;
      }
      if (!state.loaded) {
        showGate(true, "The server did not answer: " + err.message);
        return false;
      }
      if (!state.syncError) {
        toast("Sync failed: " + err.message, "error");
      }
      state.syncError = err.message || "Sync failed";
      renderQuietly();
      return false;
    } finally {
      $("sync-btn").classList.remove("is-busy");
    }
  }

  function showGate(on, message) {
    $("auth-gate").hidden = !on;
    $("app").inert = on;
    const err = $("auth-error");
    err.textContent = message || "";
    err.hidden = !message;
    if (on) {
      $("auth-token").focus();
    }
  }

  function signOut(message) {
    state.epoch++;
    closeStream("off");
    state.unsupported = new Set();
    state.openCampaigns.clear();
    state.history.clear();
    state.events = [];
    state.note = null;
    state.pendingConfirm = null;
    $("campaign-form").reset();
    $("enroll-form").reset();
    $("enr-policy").open = false;
    formError($("enroll-form"), "");
    state.enroll = newEnroll();
    clearIssued();
    resetScopes();
    state.token = "";
    state.authed = false;
    state.loaded = false;
    state.canDispatch = false;
    state.syncError = "";
    state.lastSync = 0;
    state.data = emptyData();
    state.k8sQuery = "";
    state.selected = "";
    state.policyDraft = null;
    state.pendingGuard = null;
    canvas.signature = "";
    canvas.touched = false;
    window.sessionStorage.removeItem(TOKEN_KEY);
    document.querySelectorAll("dialog[open]").forEach(function (d) {
      d.close();
    });
    setHTML($("insp-head"), "");
    setHTML($("insp-body"), "");
    state.model = buildModel();
    render();
    showGate(true, message);
  }

  /* ---------------------------------------------------------------- *
   * Live events: an authenticated fetch() stream, because EventSource
   * cannot send the Authorization header. Polling covers every gap.
   * ---------------------------------------------------------------- */

  const STREAM_SILENCE_MS = 75000; // no event and no keepalive for this long means a dead link
  const STREAM_MAX_BUFFER = 1 << 20;

  // off -> connecting -> live, then retry (just dropped) or polling (stream unavailable).
  const stream = { status: "off", ctrl: null, timer: 0, watchdog: 0, failures: 0 };

  function closeStream(status) {
    window.clearTimeout(stream.timer);
    window.clearTimeout(stream.watchdog);
    const ctrl = stream.ctrl;
    stream.ctrl = null;
    stream.status = status;
    if (ctrl) {
      ctrl.abort();
    }
  }

  function openStream() {
    closeStream(stream.failures ? stream.status : "connecting");
    const ctrl = new AbortController();
    stream.ctrl = ctrl;
    const started = Date.now();
    readStream(ctrl)
      .catch(function (err) {
        return err;
      })
      .then(function (err) {
        if (stream.ctrl !== ctrl) {
          return; // replaced or signed out
        }
        const status = err && err.status;
        if (status === 401 || status === 403) {
          closeStream("polling");
          sync({ fresh: true }); // signs out with the server's own reason if the token is bad
          return;
        }
        stream.failures = Date.now() - started > 10000 ? 1 : stream.failures + 1;
        closeStream(status || stream.failures > 3 ? "polling" : "retry");
        const wait = status === 404 ? 60000 : Math.min(30000, 1000 * Math.pow(2, stream.failures - 1));
        stream.timer = window.setTimeout(openStream, wait * (0.75 + Math.random() * 0.5));
        renderShell();
      });
  }

  async function readStream(ctrl) {
    const alive = function () {
      window.clearTimeout(stream.watchdog);
      stream.watchdog = window.setTimeout(function () {
        ctrl.abort();
      }, STREAM_SILENCE_MS);
    };
    alive();
    const resp = await fetch(API_EVENTS, {
      headers: { Accept: "text/event-stream", Authorization: "Bearer " + state.token },
      cache: "no-store",
      signal: ctrl.signal,
    });
    if (!resp.ok || !resp.body || (resp.headers.get("Content-Type") || "").indexOf("text/event-stream") !== 0) {
      const err = new Error("Event stream unavailable");
      err.status = resp.ok ? 404 : resp.status;
      ctrl.abort();
      throw err;
    }
    if (stream.ctrl !== ctrl) {
      return;
    }
    stream.status = "live";
    renderShell();
    syncSoon(); // whatever happened while disconnected

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let data = [];
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done || stream.ctrl !== ctrl) {
        return;
      }
      alive();
      buf += decoder.decode(chunk.value, { stream: true });
      if (buf.length > STREAM_MAX_BUFFER) {
        ctrl.abort();
        throw new Error("Event too large");
      }
      const lines = buf.split(/\r?\n/);
      buf = lines.pop();
      lines.forEach(function (line) {
        if (line.indexOf("data:") === 0) {
          data.push(line.slice(5).replace(/^ /, ""));
        } else if (!line && data.length) {
          const text = data.join("\n");
          data = [];
          receive(text);
        }
      });
    }
  }

  function receive(text) {
    let ev;
    try {
      ev = JSON.parse(text);
    } catch (_) {
      return;
    }
    if (!ev || typeof ev.type !== "string") {
      return;
    }
    if (ev.type === "heartbeat") {
      const agent = state.data.agents.find(function (a) {
        return a.agent_id === ev.agent_id;
      });
      if (agent) {
        agent.last_seen_at = ev.timestamp || new Date().toISOString();
        state.model = buildModel();
        renderQuietly();
        return;
      }
    }
    if (ev.type === "agent_enrolled") {
      noteEnrolled(ev);
    }
    logEvent(ev);
    animateEvent(ev);
    if (ev.type === "report_received") {
      refreshHistory(ev.target_host);
    }
    syncSoon();
  }

  const soon = { waiting: false, again: false };

  // Folds a burst of events into one refresh, and never stacks refreshes up.
  function syncSoon() {
    if (soon.waiting) {
      soon.again = true;
      return;
    }
    soon.waiting = true;
    window.setTimeout(async function () {
      soon.again = false;
      if (state.authed && !document.hidden) {
        await sync({ fresh: true });
      }
      soon.waiting = false;
      if (soon.again) {
        syncSoon();
      }
    }, 250);
  }

  function nodeForAgent(agentId) {
    const m = state.model;
    return m.byId.get("host:" + agentId) || m.byId.get("sapper:" + agentId) || null;
  }

  function nodeForTarget(target) {
    const m = state.model;
    const name = lower(target);
    return (
      m.hostByAgent.get(m.owners.get(name)) ||
      m.targets.find(function (t) {
        return lower(t.name) === name;
      }) ||
      null
    );
  }

  function eventFailed(ev) {
    return /fail|error|refus|reject/i.test(ev.detail || "");
  }

  // Heartbeats and inventories arrive all day and mean nothing on their own, so they stay out.
  function describeEvent(ev) {
    const agent = ev.agent_id ? nodeForAgent(ev.agent_id) : null;
    const who = agent && agent.type === "host" ? agent.name : ev.agent_id || "";
    const where = ev.target_host || who || "the fleet";
    const node = nodeForTarget(ev.target_host) || agent;
    const row = function (ico, tone, title) {
      return { icon: ico, tone: tone, title: title, node: node ? node.id : "" };
    };
    switch (ev.type) {
      case "job_enqueued":
        return row("radar", "violet", "Audit queued for " + where);
      case "schedule_triggered":
        return row("repeat", "violet", "Scheduled audit started for " + where);
      case "report_received":
        return row("radar", "sky", "Report received for " + where);
      case "finding_opened":
        return row("alert", "rose", "Finding opened on " + where);
      case "finding_resolved":
        return row("check", "emerald", "Finding resolved on " + where);
      case "task_dispatched":
        return row("send", "violet", "Order sent to " + (who || where));
      case "task_completed":
        return eventFailed(ev) ? row("close", "rose", "Order failed on " + (who || where)) : row("check", "emerald", "Order finished on " + (who || where));
      case "campaign_started":
        return row("target", "violet", "Campaign started on " + where);
      case "campaign_completed":
        return row("target", "emerald", "Campaign finished on " + where);
      case "agent_enrolled":
        return row("enroll", "emerald", (who || "An agent") + " enrolled");
      default:
        return null;
    }
  }

  function logEvent(ev) {
    const d = describeEvent(ev);
    if (!d) {
      return;
    }
    d.at = ev.timestamp && timeOf(ev.timestamp) ? ev.timestamp : new Date().toISOString();
    d.detail = String(ev.detail || "").slice(0, 200);
    state.events.unshift(d);
    state.events.length = Math.min(state.events.length, 40);
    state.note = d;
    window.setTimeout(function () {
      if (state.note === d) {
        state.note = null;
        quietly(renderTray);
      }
    }, 6000);
    quietly(renderTray);
    tickAges();
  }

  /* ---------------------------------------------------------------- *
   * Model: correlate inside (starfort) with outside (sapper) and policy
   * ---------------------------------------------------------------- */

  function capsOf(inv) {
    const r = inv && inv.remediation;
    if (!r || typeof r !== "object") {
      return null;
    }
    return {
      readOnly: Boolean(r.read_only),
      services: r.allowed_services || [],
      packages: r.allowed_packages || [],
      ports: (r.allowed_firewall_ports || []).map(Number),
      namespaces: r.allowed_k8s_namespaces || [],
      firewall: r.firewall_backend || "",
      packager: r.package_manager || "",
    };
  }

  // Which machine an external target belongs to. Admin policy always wins; a name or
  // address the agent reports about itself is only a hint for unclaimed targets.
  function buildOwners(d) {
    const owners = new Map();
    d.policies.forEach(function (p) {
      (p.external_targets || []).forEach(function (t) {
        owners.set(lower(t), p.agent_id);
      });
    });
    d.inventories.forEach(function (inv) {
      const addrs = (inv.listening_sockets || [])
        .map(function (s) {
          return s.local_address;
        })
        .filter(function (a) {
          return !isLoopback(a) && !isWildcard(a);
        });
      [inv.hostname].concat(addrs).forEach(function (n) {
        if (n && !owners.has(lower(n))) {
          owners.set(lower(n), inv.agent_id);
        }
      });
    });
    return owners;
  }

  function indexByAgent(list) {
    return new Map(
      list.map(function (x) {
        return [x.agent_id, x];
      })
    );
  }

  function isOpen(f) {
    return f.status === "open";
  }

  function buildModel() {
    const d = state.data;
    const owners = buildOwners(d);
    const agents = indexByAgent(d.agents);
    const invs = indexByAgent(d.inventories);
    const pols = indexByAgent(d.policies);

    const findings = d.findings.map(function (f) {
      return Object.assign({}, f, { port: Number(f.port), owner: f.agent_id || owners.get(lower(f.target_host)) || "" });
    });
    const orders = d.tasks.map(orderView).sort(function (a, b) {
      return b.createdAt - a.createdAt;
    });

    const ids = new Set(invs.keys());
    const sappers = new Map();
    const addSapper = function (id, seen) {
      sappers.set(id, { id: "sapper:" + id, type: "sapper", agentId: id, seen: seen, reports: [] });
    };
    d.agents.forEach(function (a) {
      if (a.role === "role:starfort") {
        ids.add(a.agent_id);
      } else if (a.role === "role:sapper") {
        addSapper(a.agent_id, a.last_seen_at);
      }
    });
    d.reports.forEach(function (r) {
      if (!sappers.has(r.agent_id)) {
        addSapper(r.agent_id, r.audited_at);
      }
      sappers.get(r.agent_id).reports.push(r);
    });

    const hosts = Array.from(ids)
      .sort()
      .map(function (id) {
        return buildHost(id, agents.get(id), invs.get(id), pols.get(id), owners, findings, orders);
      });

    const targets = d.reports
      .filter(function (r) {
        return !owners.has(lower(r.target_host));
      })
      .map(function (r) {
        return {
          id: "target:" + r.target_host,
          type: "target",
          name: r.target_host,
          report: r,
          ports: (r.port_results || [])
            .map(function (p) {
              return {
                key: String(p.port),
                port: Number(p.port),
                proto: "tcp",
                sockets: [],
                outside: outsideOf(r, p),
                allowed: false,
                drift: false,
                process: "",
                kind: p.reachable ? "exposure" : "filtered",
              };
            })
            .sort(comparePorts),
        };
      });

    const model = {
      hosts: hosts,
      sappers: Array.from(sappers.values()),
      targets: targets,
      owners: owners,
      findings: findings,
      orders: orders,
      open: findings.filter(isOpen),
      inFlight: orders.filter(function (o) {
        return o.inFlight;
      }),
      byId: new Map([["server", { id: "server", type: "server" }]]),
      hostByAgent: new Map(),
    };
    hosts.concat(model.sappers, targets).forEach(function (n) {
      model.byId.set(n.id, n);
    });
    hosts.forEach(function (n) {
      model.hostByAgent.set(n.agentId, n);
    });
    return model;
  }

  function outsideOf(report, p) {
    return {
      target: report.target_host,
      sapper: report.agent_id,
      reachable: Boolean(p.reachable),
      latency: Number(p.latency_ms) || 0,
      error: p.error || "",
    };
  }

  function comparePorts(a, b) {
    return a.port - b.port || (a.proto < b.proto ? -1 : 1);
  }

  function byUrgency(a, b) {
    return PORT_KINDS[a.kind].rank - PORT_KINDS[b.kind].rank || comparePorts(a, b);
  }

  function buildHost(agentId, agent, inv, policy, owners, allFindings, orders) {
    const reports = state.data.reports.filter(function (r) {
      return owners.get(lower(r.target_host)) === agentId;
    });
    const open = allFindings.filter(function (f) {
      return f.owner === agentId && isOpen(f);
    });
    const driftPorts = new Set(
      open
        .filter(function (f) {
          return f.category === "POSTURE_DRIFT";
        })
        .map(function (f) {
          return f.port;
        })
    );
    const allowed = new Set(((policy && policy.intended_public_ports) || []).map(Number));

    const map = new Map();
    const entry = function (port, proto) {
      const key = proto === "udp" ? port + "/udp" : String(port);
      if (!map.has(key)) {
        map.set(key, { key: key, port: port, proto: proto, sockets: [], outside: null });
      }
      return map.get(key);
    };
    ((inv && inv.listening_sockets) || []).forEach(function (s) {
      if (s.local_address === "127.0.0.11") {
        return; // Docker's embedded DNS resolver, internal to a container namespace
      }
      entry(Number(s.port), s.protocol === "udp" ? "udp" : "tcp").sockets.push(s);
    });
    reports.forEach(function (r) {
      (r.port_results || []).forEach(function (p) {
        const e = entry(Number(p.port), "tcp");
        if (!e.outside || (p.reachable && !e.outside.reachable)) {
          e.outside = outsideOf(r, p);
        }
      });
    });

    const ports = Array.from(map.values()).sort(comparePorts);
    ports.forEach(function (p) {
      const named = p.sockets.find(function (s) {
        return s.process_name;
      });
      p.process = named ? named.process_name : "";
      p.allowed = p.proto === "tcp" && allowed.has(p.port);
      p.drift = p.proto === "tcp" && Boolean(p.outside && p.outside.reachable) && driftPorts.has(p.port);
      p.kind = classifyPort(p);
    });

    const os = (inv && inv.os) || {};
    const heartbeat = agent && agent.last_seen_at;
    const collected = inv && inv.collected_at;
    return {
      id: "host:" + agentId,
      type: "host",
      agentId: agentId,
      name: (inv && inv.hostname) || (agent && agent.hostname) || agentId,
      os: [os.distribution || os.family, os.version].filter(Boolean).join(" "),
      kernel: [os.kernel_version, os.architecture].filter(Boolean).join(" "),
      seen: timeOf(heartbeat) >= timeOf(collected) ? heartbeat : collected,
      inventory: inv || null,
      k8s: (inv && inv.kubernetes) || null,
      policy: policy || null,
      reports: reports,
      caps: capsOf(inv),
      ports: ports,
      exposed: ports.filter(function (p) {
        return p.kind === "exposure";
      }),
      drifted: ports.filter(function (p) {
        return p.drift;
      }),
      open: open,
      inFlight: orders.filter(function (o) {
        return o.inFlight && o.agentId === agentId;
      }),
    };
  }

  function classifyPort(p) {
    if (p.outside && p.outside.reachable) {
      if (!p.allowed) {
        return "exposure";
      }
      return p.drift ? "drift" : "public";
    }
    const localOnly =
      p.sockets.length > 0 &&
      p.sockets.every(function (s) {
        return isLoopback(s.local_address);
      });
    if (localOnly) {
      return "loopback";
    }
    return p.outside ? "filtered" : "unprobed";
  }

  function describeOrder(action, params) {
    const p = params || {};
    if (action === FIREWALL && p.apply_firewall_rule) {
      const f = p.apply_firewall_rule;
      return {
        icon: "wall",
        title: (f.decision === "allow" ? "Allow" : "Block") + " port " + f.port + (f.protocol === "udp" ? "/udp" : "") + (f.direction === "outbound" ? " outbound" : ""),
        subject: f.source_cidr === "0.0.0.0/0" || f.source_cidr === "::/0" ? "" : "from " + f.source_cidr,
      };
    }
    if (action === REVOKE && p.revoke_firewall_rule) {
      const rule = describeOrder(FIREWALL, { apply_firewall_rule: p.revoke_firewall_rule });
      return { icon: "undo", title: "Roll back “" + rule.title + "”", subject: rule.subject };
    }
    if (action === MANAGE && p.manage_service) {
      const verb = { reload: "Reload ", restart: "Restart ", stop: "Stop " }[p.manage_service.operation] || "Manage ";
      return { icon: "power", title: verb + p.manage_service.unit_name, subject: "" };
    }
    if (action === RELOAD && p.reload_service) {
      return { icon: "reload", title: "Reload " + p.reload_service.unit_name, subject: "" };
    }
    if (action === UPDATE && p.update_package) {
      return { icon: "box", title: "Update " + p.update_package.package_name, subject: "to " + p.update_package.target_version };
    }
    if (action === K8S_RESTART && p.k8s_rollout_restart) {
      const w = p.k8s_rollout_restart;
      return { icon: "repeat", title: "Rollout restart " + w.name, subject: w.kind + " in " + w.namespace };
    }
    if (action === K8S_SCALE && p.k8s_scale_workload) {
      const w = p.k8s_scale_workload;
      return { icon: "scale", title: Number(w.replicas) ? "Scale " + w.name + " to " + w.replicas : "Isolate " + w.name + ", scale to 0", subject: w.kind + " in " + w.namespace };
    }
    if (action === K8S_NETPOL && p.k8s_apply_network_policy) {
      const w = p.k8s_apply_network_policy;
      return { icon: "shield", title: "Deny " + [w.deny_ingress && "ingress", w.deny_egress && "egress"].filter(Boolean).join(" and ") + " for " + w.pod_selector_key + "=" + w.pod_selector_value, subject: "in " + w.namespace };
    }
    return { icon: "bolt", title: String(action || "Order"), subject: "" };
  }

  // Signed -> Pulled -> Applied -> Checked, from the server's task and job records.
  function orderView(rec) {
    const t = rec.task || {};
    const now = Date.now();
    const failed = rec.status === "failed";
    const applied = rec.status === "succeeded";
    const pulled = Boolean(rec.dispatched_at) || failed || applied;
    const expiry = timeOf(t.expires_at);
    const expired = rec.status === "queued" && expiry > 0 && expiry < now;
    const stale = rec.status === "dispatched" && now - timeOf(rec.dispatched_at) > STALE_PULL_MS;
    const checks = state.data.jobs.filter(function (j) {
      return j.triggered_by_task_id && j.triggered_by_task_id === t.task_id;
    });
    const checked =
      checks.length > 0 &&
      checks.every(function (j) {
        return j.status === "completed";
      });

    let status = "Waiting for the agent to pull it";
    let tone = "violet";
    if (failed) {
      status = "Failed";
      tone = "rose";
    } else if (expired) {
      status = "Expired before pickup";
      tone = "muted";
    } else if (stale) {
      status = "No result reported";
      tone = "amber";
    } else if (applied) {
      status = checked ? "Applied and re-checked" : checks.length ? "Applied, re-check queued" : "Applied, no target to re-check";
      tone = "emerald";
    } else if (pulled) {
      status = "Applying";
    }

    return Object.assign(describeOrder(t.action, t.parameters), {
      id: t.task_id || "",
      agentId: t.target_agent_id || "",
      action: t.action,
      params: t.parameters || {},
      status: status,
      tone: tone,
      applied: applied,
      inFlight: (rec.status === "queued" && !expired) || (rec.status === "dispatched" && !stale),
      detail: rec.result_detail || "",
      created: rec.created_at,
      createdAt: timeOf(rec.created_at),
      steps: [
        { label: "Signed", state: "done" },
        { label: "Pulled", state: pulled ? "done" : expired ? "fail" : "active" },
        { label: "Applied", state: failed || stale ? "fail" : applied ? "done" : pulled ? "active" : "todo" },
        { label: "Checked", state: !applied ? "todo" : checked ? "done" : checks.length ? "active" : "skip" },
      ],
    });
  }

  function pendingBlock(host, p) {
    return host.inFlight.some(function (o) {
      const f = o.params.apply_firewall_rule;
      return o.action === FIREWALL && f && f.decision === "deny" && Number(f.port) === p.port && f.protocol === p.proto;
    });
  }

  function pendingReload(host, unit) {
    return host.inFlight.some(function (o) {
      return o.action === RELOAD && o.params.reload_service && o.params.reload_service.unit_name === unit;
    });
  }

  function tcpPort(host, port) {
    return (
      host &&
      host.ports.find(function (x) {
        return x.port === Number(port) && x.proto === "tcp";
      })
    );
  }

  function isSSH(host, port) {
    const p = tcpPort(host, port);
    return Number(port) === 22 || Boolean(p && /^sshd?$/.test(p.process));
  }

  // The allowlisted unit that most likely serves this port.
  function reloadUnit(host, port) {
    const units = ((host.caps && host.caps.services) || []).filter(function (u) {
      return RE_UNIT.test(u);
    });
    if (isSSH(host, port)) {
      // Debian calls it ssh, others sshd. Never fall back to some unrelated service.
      return (
        units.find(function (u) {
          return RE_SSH_UNIT.test(u);
        }) || ""
      );
    }
    const p = tcpPort(host, port);
    const match =
      p &&
      p.process &&
      units.find(function (u) {
        return u.indexOf(p.process) === 0;
      });
    return match || units[0] || "";
  }

  /* ---------------------------------------------------------------- *
   * Findings copy
   * ---------------------------------------------------------------- */

  function describeFinding(f) {
    switch (f.rule) {
      case "unintended_public_port":
        return { title: "Exposed Port", kind: "Network", icon: "alert", tone: "rose", source: f.owner ? "both" : "outside", direct: true };
      case "tls_cert_expiry":
        return { title: "Expiring Certificate", kind: "TLS", icon: "cert", tone: f.severity === "CRITICAL" ? "rose" : "amber", source: "outside", direct: false, fix: "Renew the certificate on the host" };
      case "tls_protocol":
        return { title: "Untrusted / Weak TLS", kind: "TLS", icon: "unlock", tone: "amber", source: "outside", direct: false };
      case "http_security_headers":
        return { title: "Missing HTTP Headers", kind: "Web", icon: "headers", tone: "amber", source: "outside", direct: false };
      case "exposed_sensitive_path":
        return {
          title: "Private File Is Public",
          kind: "Web",
          icon: "file",
          tone: "rose",
          source: "outside",
          direct: false,
          hint: "Anyone can download it. Treat every password or key in it as leaked and replace them.",
          fix: "Move the file out of the web root, or deny the path in the server config",
        };
      case "cors_misconfig":
        return {
          title: "Any Site Can Read Signed-in Data",
          kind: "Web",
          icon: "globe",
          tone: "rose",
          source: "outside",
          direct: false,
          hint: "CORS accepts every origin and also allows credentials, so a hostile page can act as a signed-in visitor.",
          fix: "List the exact origins you trust, or stop sending Access-Control-Allow-Credentials",
        };
      case "insecure_cookie":
        return {
          title: "Unprotected Cookie",
          kind: "Web",
          icon: "cookie",
          tone: "amber",
          source: "outside",
          direct: false,
          hint: "Without Secure and HttpOnly, a session cookie can be read on the network or by a script.",
          fix: "Set Secure, HttpOnly and SameSite on the cookie",
        };
      case "ssh_root_login_exposed":
        return {
          title: "Root Can Sign In Over SSH",
          kind: "SSH",
          icon: "terminal",
          tone: "rose",
          source: "both",
          direct: false,
          hint: "SSH answers from outside and sshd accepts root. Check that another admin account can sign in before you change this.",
          fix: "Set PermitRootLogin no in sshd_config",
        };
      case "ssh_password_auth_exposed":
        return {
          title: "SSH Accepts Passwords",
          kind: "SSH",
          icon: "terminal",
          tone: "amber",
          source: "both",
          direct: false,
          hint: "SSH answers from outside and passwords can be guessed. Check that your key works before you turn them off.",
          fix: "Set PasswordAuthentication no in sshd_config",
        };
      case "k8s_api_exposed":
        return {
          title: "Kubernetes API Is Public",
          kind: "Kubernetes",
          icon: "helm",
          tone: "rose",
          source: "both",
          direct: false,
          hint: "Anyone can reach the cluster's control plane and try credentials or known bugs. Nodes and administrators still need this port, so narrow who can reach it instead of blocking everyone.",
          fix: "Limit the API port to your nodes and admin network",
        };
      case "k8s_kubelet_exposed":
        return {
          title: "Kubelet Is Public",
          kind: "Kubernetes",
          icon: "helm",
          tone: "rose",
          source: "both",
          direct: false,
          hint: "The kubelet can run commands inside every pod on this node. Only the cluster's own control plane should reach it.",
          fix: "Limit the kubelet port to the control plane, and turn anonymous access off",
        };
      case "k8s_privileged_workload":
        return {
          title: "Privileged Pod",
          kind: "Kubernetes",
          icon: "unlock",
          tone: "rose",
          source: "inside",
          direct: false,
          pods: "Privileged",
          hint: "Whoever breaks into this container controls the whole node. Until the manifest is fixed you can scale it to 0, unless the cluster depends on it.",
          fix: "Remove privileged: true and add only the capabilities it needs",
        };
      case "k8s_host_network_workload":
        return {
          title: "Pod Shares the Host Network",
          kind: "Kubernetes",
          icon: "globe",
          tone: "amber",
          source: "inside",
          direct: false,
          pods: "HostNetwork",
          hint: "It sees the node's traffic and local services, and most network plugins do not apply NetworkPolicy to it.",
          fix: "Remove hostNetwork: true and publish the port with a Service",
        };
      case "k8s_ingress_no_tls":
        return {
          title: "Ingress Without TLS",
          kind: "Kubernetes",
          icon: "unlock",
          tone: "amber",
          source: "inside",
          direct: false,
          hint: "Visitors reach this service over plain HTTP, so passwords and sessions can be read on the way.",
          fix: "Add a tls section with a certificate secret to the Ingress",
        };
      default:
        return { title: f.title || "Configuration drift", kind: "Config", icon: "drift", tone: "amber", source: "outside", direct: false };
    }
  }

  function sourceTag(kind) {
    if (kind === "inside") {
      return h`<span class="src src-inside" title="Reported by the agent on the machine">${icon("server")}Inside · starfort</span>`;
    }
    if (kind === "outside") {
      return h`<span class="src src-outside" title="Probed from outside the perimeter">${icon("radar")}Outside · sapper</span>`;
    }
    return h`<span class="src src-both" title="The outside probe matched against what the machine reports">${icon("shieldcheck")}Inside + Outside</span>`;
  }

  // Findings about a workload carry no port.
  function endpointText(target, port) {
    if (!port) {
      return String(target);
    }
    return String(target).indexOf(":") !== -1 ? "[" + target + "]:" + port : target + ":" + port;
  }

  /* ---------------------------------------------------------------- *
   * Remediation actions
   * ---------------------------------------------------------------- */

  function blockPayload(host, p) {
    const v6 = p.outside && String(p.outside.target).indexOf(":") !== -1;
    return {
      target_agent_id: host.agentId,
      action: FIREWALL,
      parameters: {
        apply_firewall_rule: { direction: "inbound", decision: "deny", protocol: p.proto, source_cidr: v6 ? "::/0" : "0.0.0.0/0", port: p.port },
      },
      ttl_seconds: 300,
    };
  }

  function reloadPayload(agentId, unit) {
    return { target_agent_id: agentId, action: RELOAD, parameters: { reload_service: { unit_name: unit } }, ttl_seconds: 300 };
  }

  // Undoes exactly the rule an earlier order applied.
  function rollbackPayload(o) {
    const f = o.params.apply_firewall_rule;
    return {
      target_agent_id: o.agentId,
      action: REVOKE,
      parameters: {
        revoke_firewall_rule: { direction: f.direction, decision: f.decision, protocol: f.protocol, source_cidr: f.source_cidr, port: Number(f.port) },
      },
      ttl_seconds: 300,
    };
  }

  function validPort(n) {
    return Number.isInteger(n) && n >= 1 && n <= 65535;
  }

  // The workload kinds each action accepts.
  const K8S_KINDS = {
    [K8S_RESTART]: ["Deployment", "StatefulSet", "DaemonSet"],
    [K8S_SCALE]: ["Deployment", "StatefulSet"],
    [K8S_NETPOL]: ["Deployment", "StatefulSet", "DaemonSet"],
  };

  function validReplicas(n) {
    return Number.isInteger(n) && n >= 0 && n <= 100;
  }

  // Returns "" unless every part is safe to paste into a shell.
  function cliCommand(payload, keyPath) {
    const key = keyPath || "admin_ed25519.key";
    const p = payload.parameters;
    if (!RE_IDENT.test(payload.target_agent_id) || !RE_KEYPATH.test(key)) {
      return "";
    }
    let args = "";
    if (payload.action === FIREWALL || payload.action === REVOKE) {
      const f = p.apply_firewall_rule || p.revoke_firewall_rule;
      if (!RE_CIDR.test(f.source_cidr) || !validPort(f.port)) {
        return "";
      }
      args =
        " -direction " + (f.direction === "outbound" ? "outbound" : "inbound") +
        " -decision " + (f.decision === "allow" ? "allow" : "deny") +
        " -proto " + (f.protocol === "udp" ? "udp" : "tcp") +
        " -cidr " + f.source_cidr +
        " -port " + f.port;
    } else if (payload.action === RELOAD) {
      if (!RE_UNIT.test(p.reload_service.unit_name)) {
        return "";
      }
      args = " -unit " + p.reload_service.unit_name;
    } else if (payload.action === MANAGE) {
      const m = p.manage_service;
      if (!RE_UNIT.test(m.unit_name) || ["reload", "restart", "stop"].indexOf(m.operation) === -1) {
        return "";
      }
      args = " -unit " + m.unit_name + " -op " + m.operation;
    } else if (payload.action === K8S_RESTART || payload.action === K8S_SCALE) {
      const w = p.k8s_rollout_restart || p.k8s_scale_workload;
      const scaling = payload.action === K8S_SCALE;
      if (!RE_K8S_NAME.test(w.namespace) || !RE_K8S_NAME.test(w.name) || K8S_KINDS[payload.action].indexOf(w.kind) === -1 || (scaling && !validReplicas(w.replicas))) {
        return "";
      }
      args = " -ns " + w.namespace + " -kind " + w.kind + " -name " + w.name + (scaling ? " -replicas " + w.replicas : "");
    } else if (payload.action === K8S_NETPOL) {
      const w = p.k8s_apply_network_policy;
      if (!RE_K8S_NAME.test(w.namespace) || !RE_K8S_NAME.test(w.policy_name) || !RE_LABEL_KEY.test(w.pod_selector_key) || !RE_LABEL_VALUE.test(w.pod_selector_value)) {
        return "";
      }
      args =
        " -ns " + w.namespace + " -policy " + w.policy_name +
        " -selector-key " + w.pod_selector_key + " -selector-val " + w.pod_selector_value +
        " -deny-ingress=" + Boolean(w.deny_ingress) + " -deny-egress=" + Boolean(w.deny_egress);
    } else {
      if (!RE_PKG.test(p.update_package.package_name) || !RE_VER.test(p.update_package.target_version)) {
        return "";
      }
      args = " -package " + p.update_package.package_name + " -version " + p.update_package.target_version;
    }
    return (
      "vauban-ctl sign -key " + key + " -agent " + payload.target_agent_id + " -action " + payload.action + args +
      " -ttl " + Math.round(payload.ttl_seconds / 60) + "m -submit"
    );
  }

  function readOnlyBadge() {
    return badge("muted", "Host is read-only", "Start starfort on this machine with -read-only=false to let it apply orders", "lock");
  }

  function queuedBadge(text) {
    return h`<button type="button" class="badge tone-violet" data-act="view" data-view="remediation"><span class="spinner"></span>${text}</button>`;
  }

  // Same outcome everywhere a port can be blocked: a button when it will work, a reason when it won't.
  function blockControl(host, p, where) {
    const caps = host.caps;
    if (pendingBlock(host, p)) {
      return queuedBadge("Block queued");
    }
    if (caps && caps.readOnly) {
      return readOnlyBadge();
    }
    if (caps && caps.ports.indexOf(p.port) === -1) {
      return badge("amber", "Not in host allowlist", "Add " + p.port + " to allowed_firewall_ports in this machine's starfort config", "drift");
    }
    const fk = where + "-block-" + host.agentId + "-" + p.key;
    if (state.canDispatch) {
      const busy = state.busy.has("block:" + host.agentId + ":" + p.key);
      return h`<button type="button" class="btn btn-sm btn-danger" data-act="block" data-agent="${host.agentId}" data-port="${p.key}" data-fk="${fk}" ${busy ? "disabled" : ""}>${icon("wall")}Block port now</button>`;
    }
    return h`<button type="button" class="btn btn-sm" data-act="copy-block" data-agent="${host.agentId}" data-port="${p.key}" data-fk="${fk}" title="Sign it on your offline workstation">${icon("copy")}Copy block command</button>`;
  }

  function allowControl(host, p, where) {
    if (p.proto !== "tcp") {
      return "";
    }
    const target = (p.outside && p.outside.target) || "";
    return h`<button type="button" class="btn btn-sm" data-act="allow" data-agent="${host.agentId}" data-port="${p.port}" data-target="${target}" data-fk="${where}-allow-${host.agentId}-${p.key}">${icon("check")}Allow in policy</button>`;
  }

  function reloadControl(host, port, where) {
    const caps = host.caps;
    if (caps && caps.readOnly) {
      return readOnlyBadge();
    }
    const unit = reloadUnit(host, port);
    if (!unit) {
      return caps
        ? badge("amber", "Not in host allowlist", "Add the service to allowed_services in this machine's starfort config", "drift")
        : badge("muted", "Allowlist not reported", "This machine has not sent its remediation settings yet");
    }
    if (pendingReload(host, unit)) {
      return queuedBadge("Reload queued");
    }
    const live = state.canDispatch;
    const busy = state.busy.has("reload:" + host.agentId + ":" + unit);
    return h`<button type="button" class="btn btn-sm" data-act="${live ? "reload" : "copy-reload"}" data-agent="${host.agentId}" data-unit="${unit}" data-fk="${where}-reload-${host.agentId}-${port}" title="${unit}" ${busy ? "disabled" : ""}>${icon(live ? "reload" : "copy")}${live ? "Reload " + unit : "Copy reload command"}</button>`;
  }

  // Offered on a firewall rule that was applied, until something has undone it.
  function rollbackControl(o) {
    if (o.action !== FIREWALL || !o.applied || !o.params.apply_firewall_rule) {
      return "";
    }
    const same = JSON.stringify(rollbackPayload(o).parameters.revoke_firewall_rule);
    const undone = state.model.orders.filter(function (x) {
      const r = x.params.revoke_firewall_rule;
      return (
        r &&
        x.agentId === o.agentId &&
        x.createdAt >= o.createdAt &&
        JSON.stringify(rollbackPayload({ agentId: x.agentId, params: { apply_firewall_rule: r } }).parameters.revoke_firewall_rule) === same
      );
    });
    if (
      undone.some(function (x) {
        return x.inFlight;
      })
    ) {
      return h`<span class="badge tone-violet"><span class="spinner"></span>Rollback queued</span>`;
    }
    if (
      undone.some(function (x) {
        return x.applied;
      })
    ) {
      return badge("muted", "Rolled back", "", "undo");
    }
    const host = state.model.hostByAgent.get(o.agentId);
    if (host && host.caps && host.caps.readOnly) {
      return readOnlyBadge();
    }
    const port = Number(o.params.apply_firewall_rule.port);
    if (host && host.caps && host.caps.ports.indexOf(port) === -1) {
      return badge("amber", "Not in host allowlist", "Add " + port + " to allowed_firewall_ports in this machine's starfort config to roll this back", "drift");
    }
    const live = state.canDispatch;
    return h`<button type="button" class="btn btn-sm" data-act="rollback" data-id="${o.id}" data-fk="rollback-${o.id}" title="${live ? "Sends an order that removes this rule" : "Fills in the command for you to sign"}" ${state.busy.has("rollback:" + o.id) ? "disabled" : ""}>${icon("undo")}Rollback</button>`;
  }

  async function dispatch(payload, busyKey) {
    if (state.busy.has(busyKey)) {
      return;
    }
    state.busy.add(busyKey);
    render();
    try {
      await api(API_DISPATCH, { method: "POST", body: payload });
      toast(describeOrder(payload.action, payload.parameters).title + " queued. " + payload.target_agent_id + " picks it up on its next check-in.");
      await sync({ fresh: true });
    } catch (err) {
      handleWriteError(err);
    } finally {
      state.busy.delete(busyKey);
      render();
    }
  }

  function handleWriteError(err) {
    if (err.status === 401) {
      signOut("Your session is no longer valid. Sign in again.");
      return;
    }
    toast(err.message || "Request failed", "error");
  }

  // Why an order could cut off SSH, or "" when it cannot.
  function sshRisk(payload) {
    const p = payload.parameters;
    const host = state.model.hostByAgent.get(payload.target_agent_id);
    const name = host ? host.name : payload.target_agent_id;
    const block = p.apply_firewall_rule;
    const undo = p.revoke_firewall_rule;
    const svc = p.manage_service;
    if (block && block.decision === "deny" && block.protocol === "tcp" && isSSH(host, block.port)) {
      return "Port " + block.port + " carries SSH on " + name + ". Blocking it " + (block.direction === "outbound" ? "to " : "from ") + block.source_cidr + " can lock you out.";
    }
    if (undo && undo.decision === "allow" && undo.protocol === "tcp" && isSSH(host, undo.port)) {
      return "The rule you are removing lets SSH through port " + undo.port + " on " + name + ". Without it you can be locked out.";
    }
    if (svc && svc.operation === "stop" && RE_SSH_UNIT.test(svc.unit_name)) {
      return "Stopping " + svc.unit_name + " ends SSH access to " + name + " until something starts it again.";
    }
    return "";
  }

  // Losing SSH can mean losing the only way in, so it always asks first.
  function guardedDispatch(payload, busyKey) {
    const risk = sshRisk(payload);
    if (risk) {
      state.pendingGuard = { payload: payload, busyKey: busyKey };
      $("ssh-guard-desc").textContent = risk + " Go on only if you have console access or another way in.";
      $("ssh-guard-modal").showModal();
      return;
    }
    dispatch(payload, busyKey);
  }

  async function savePolicy(agentId, targets, ports) {
    await api(API + "/policies", {
      method: "PUT",
      body: { agent_id: agentId, external_targets: targets, intended_public_ports: ports },
    });
    await sync({ fresh: true });
  }

  function currentPolicy(agentId) {
    const p = state.data.policies.find(function (x) {
      return x.agent_id === agentId;
    });
    return { targets: ((p && p.external_targets) || []).slice(), ports: ((p && p.intended_public_ports) || []).map(Number) };
  }

  function includesTarget(list, target) {
    return list.some(function (t) {
      return lower(t) === lower(target);
    });
  }

  async function changePolicyPort(agentId, port, allow, target) {
    const cur = currentPolicy(agentId);
    // The server only correlates targets named in policy, so make the mapping explicit.
    if (allow && target && !includesTarget(cur.targets, target)) {
      cur.targets.push(target);
    }
    const ports = new Set(cur.ports);
    if (allow) {
      ports.add(port);
    } else {
      ports.delete(port);
    }
    try {
      await savePolicy(agentId, cur.targets, sortNums(ports));
      const host = state.model.hostByAgent.get(agentId);
      toast("Port " + port + (allow ? " allowed on " : " removed from policy on ") + (host ? host.name : agentId));
    } catch (err) {
      handleWriteError(err);
    }
  }

  function sortNums(iter) {
    return Array.from(iter).sort(function (a, b) {
      return a - b;
    });
  }

  function newJobId() {
    const buf = new Uint8Array(6);
    window.crypto.getRandomValues(buf);
    return (
      "job-" +
      Array.from(buf, function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("")
    );
  }

  function postAudit(target, ports, checks) {
    return api(API + "/jobs", { method: "POST", body: Object.assign({ job_id: newJobId(), target_host: target, ports: ports }, checks) });
  }

  const PATH_RULES = ["exposed_sensitive_path"];
  const SSH_RULES = ["ssh_root_login_exposed", "ssh_password_auth_exposed"];

  // A repeat audit keeps the deeper checks this target already had, so its findings can clear.
  function checksFor(target) {
    const same = function (t) {
      return lower(t) === lower(target);
    };
    const had = function (flag, rules) {
      return (
        state.data.jobs.some(function (j) {
          return j.job && j.job[flag] && same(j.job.target_host);
        }) ||
        state.model.open.some(function (f) {
          return rules.indexOf(f.rule) !== -1 && same(f.target_host);
        })
      );
    };
    return { check_tls: true, check_http_headers: true, check_http_paths: had("check_http_paths", PATH_RULES), check_ssh: had("check_ssh", SSH_RULES) };
  }

  function checkNames(x) {
    return [x.check_tls && "TLS", x.check_http_headers && "HTTP", x.check_http_paths && "Paths", x.check_ssh && "SSH"].filter(Boolean);
  }

  // Everything worth probing again: last probe, policy, and what the machine listens on.
  function portsToAudit(target) {
    const report = state.data.reports.find(function (r) {
      return lower(r.target_host) === lower(target);
    });
    const set = new Set(
      ((report && report.port_results) || []).map(function (p) {
        return Number(p.port);
      })
    );
    const host = state.model.hostByAgent.get(state.model.owners.get(lower(target)));
    if (host) {
      currentPolicy(host.agentId).ports.forEach(function (p) {
        set.add(p);
      });
      host.ports.forEach(function (p) {
        if (p.proto === "tcp" && p.kind !== "loopback") {
          set.add(p.port);
        }
      });
    }
    return sortNums(set).slice(0, MAX_PORTS);
  }

  function auditQueued(target) {
    return state.data.jobs.some(function (j) {
      return j.status !== "completed" && lower(j.job && j.job.target_host) === lower(target);
    });
  }

  function hostTargets(host) {
    const out = currentPolicy(host.agentId).targets;
    host.reports.forEach(function (r) {
      if (!includesTarget(out, r.target_host)) {
        out.push(r.target_host);
      }
    });
    return out;
  }

  async function reaudit(targets, agent) {
    const ready = targets.filter(function (t) {
      return portsToAudit(t).length;
    });
    if (!ready.length) {
      openAuditSheet(targets[0] || "", agent);
      return;
    }
    try {
      for (const t of ready) {
        await postAudit(t, portsToAudit(t), checksFor(t));
      }
      toast("Audit queued for " + ready.join(", "));
      await sync({ fresh: true });
    } catch (err) {
      handleWriteError(err);
    }
  }

  /* ---------------------------------------------------------------- *
   * Shared fragments
   * ---------------------------------------------------------------- */

  function portChip(p, nodeId) {
    const k = PORT_KINDS[p.kind];
    const label = ":" + p.port + (p.proto === "udp" ? " udp" : "") + (p.kind === "loopback" ? " local" : "");
    const tip = [k.label, p.process, p.drift && p.kind === "exposure" ? "also has other open issues" : ""].filter(Boolean).join(", ");
    return h`<button type="button" class="chip tone-${k.tone}" data-act="open-port" data-id="${nodeId}" data-port="${p.key}" data-fk="chip-${nodeId}-${p.key}" title="${tip}" aria-label="Port ${p.port} ${p.proto}, ${tip}">${icon(k.icon)}<span>${label}</span></button>`;
  }

  function portChips(ports, nodeId, max) {
    // Keep the ports that need attention when a machine has too many to show.
    const shown = ports.length > max ? ports.slice().sort(byUrgency).slice(0, max - 1).sort(comparePorts) : ports;
    const rest = ports.length - shown.length;
    return h`<div class="chips">${shown.map(function (p) {
      return portChip(p, nodeId);
    })}${rest > 0 ? h`<button type="button" class="chip tone-muted" data-act="select" data-id="${nodeId}" data-fk="chip-${nodeId}-more">+${rest} more</button>` : ""}</div>`;
  }

  function stepsHTML(steps) {
    const words = { done: "done", active: "in progress", fail: "failed", todo: "not started", skip: "not needed" };
    return h`<ol class="steps">${steps.map(function (s) {
      return h`<li class="step is-${s.state}"><span class="step-dot">${s.state === "done" ? icon("check") : s.state === "fail" ? icon("close") : ""}</span>${s.label}<span class="sr-only">, ${words[s.state]}</span></li>`;
    })}</ol>`;
  }

  function hostLink(agentId, fallback) {
    const host = state.model.hostByAgent.get(agentId);
    if (!host) {
      return h`<span class="host-name">${fallback || agentId}</span>`;
    }
    return h`<button type="button" class="link host-name" data-act="open-host" data-id="${host.id}">${host.name}</button>`;
  }

  function orderHTML(o, compact) {
    return h`<li class="order">
      <span class="order-icon tone-${o.tone}">${icon(o.icon)}</span>
      <div class="order-main">
        <div class="order-top"><b>${o.title}</b>${o.subject ? h`<span class="mono sub">${o.subject}</span>` : ""}<span class="push">${ago(o.created)}</span></div>
        <div class="order-meta">${hostLink(o.agentId)}<span class="tone-text-${o.tone}">${o.status}</span></div>
        ${stepsHTML(o.steps)}
        ${!compact && o.detail ? h`<p class="order-detail mono">${o.detail}</p>` : ""}
        ${compact ? "" : h`<div class="order-foot"><span class="order-id mono">${o.id}</span>${rollbackControl(o)}</div>`}
      </div>
    </li>`;
  }

  function jobHTML(rec) {
    const j = rec.job || {};
    const done = rec.status === "completed";
    const leased = rec.status === "leased";
    return h`<li class="order">
      <span class="order-icon tone-${done ? "sky" : "violet"}">${icon("radar")}</span>
      <div class="order-main">
        <div class="order-top"><b>${rec.triggered_by_task_id ? "Re-check" : "Audit"} <span class="mono">${j.target_host}</span></b><span class="push">${ago(rec.created_at)}</span></div>
        <div class="order-meta"><span>${plural((j.ports || []).length, "port")}</span><span>${checkNames(j).join(", ")}</span><span>${rec.leased_by || (done ? "" : "Waiting for a sapper")}</span></div>
        ${stepsHTML([
          { label: "Queued", state: "done" },
          { label: "Probing", state: done ? "done" : leased ? "active" : "todo" },
          { label: "Reported", state: done ? "done" : "todo" },
        ])}
      </div>
    </li>`;
  }

  function timeline(limit, compact) {
    const items = state.model.orders
      .map(function (o) {
        return { at: o.createdAt, html: orderHTML(o, compact) };
      })
      .concat(
        state.data.jobs.map(function (j) {
          return { at: timeOf(j.created_at), html: jobHTML(j) };
        })
      )
      .sort(function (a, b) {
        return b.at - a.at;
      });
    return {
      total: items.length,
      html: items.slice(0, limit).map(function (x) {
        return x.html;
      }),
    };
  }

  function findingHTML(f, where) {
    const d = describeFinding(f);
    const host = f.owner ? state.model.hostByAgent.get(f.owner) : null;
    const open = isOpen(f);
    let path = "";
    let steps = [];
    let controls = "";
    if (open && !f.owner) {
      path = "Not mapped to a machine yet";
      controls = h`<button type="button" class="btn btn-sm" data-act="map-target" data-target="${f.target_host}" data-fk="${where}-map-${f.finding_id}">${icon("map")}Map to a machine</button>`;
    } else if (open && d.direct) {
      const p = tcpPort(host, f.port) || { key: String(f.port), port: f.port, proto: "tcp", outside: { target: f.target_host } };
      path = "Direct starfort fix";
      steps = ["Block the port", "Sapper re-checks"];
      controls = host ? [blockControl(host, p, where), allowControl(host, p, where)] : "";
    } else if (open && d.kind === "Kubernetes") {
      path = "Cluster fix";
      steps = [d.fix, "Apply the change", d.source === "inside" ? "The next inventory confirms it" : "Sapper re-checks"];
      controls = host && host.k8s ? h`<button type="button" class="btn btn-sm" data-act="open-k8s" data-id="${host.id}" data-query="${d.pods || ""}" data-fk="${where}-k8s-${f.finding_id}">${icon("helm")}${d.pods ? "See these pods" : "Open cluster"}</button>` : "";
    } else if (open) {
      path = "Host fix + starfort reload";
      steps = [d.fix || "Fix the config on the host", "Reload the service", "Sapper re-checks"];
      controls = host ? reloadControl(host, f.port, where) : "";
    }
    return h`<article class="finding ${open ? "" : "is-resolved"}">
      <span class="finding-icon tone-${open ? d.tone : "muted"}">${icon(open ? d.icon : "check")}</span>
      <div class="finding-main">
        <div class="finding-top"><h3>${d.title}</h3><span class="mono endpoint">${endpointText(f.target_host, f.port)}</span><span class="push">${open ? h`seen ${ago(f.last_seen_at)}` : h`resolved ${ago(f.resolved_at || f.last_seen_at)}`}</span></div>
        <p class="finding-desc">${f.description}</p>
        ${open && d.hint ? h`<p class="finding-desc finding-hint">${d.hint}</p>` : ""}
        <div class="finding-foot">${badge("muted", d.kind)}${sourceTag(d.source)}${path ? h`<span class="path-kind">${path}</span>` : ""}</div>
        ${steps.length ? h`<ol class="path-steps">${steps.map(function (s) {
          return h`<li>${s}</li>`;
        })}</ol>` : ""}
        ${controls ? h`<div class="actions actions-sm">${controls}</div>` : ""}
      </div>
    </article>`;
  }

  const SEVERITY = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  function sortFindings(list) {
    return list.slice().sort(function (a, b) {
      if (a.status !== b.status) {
        return isOpen(a) ? -1 : 1;
      }
      return SEVERITY.indexOf(a.severity) - SEVERITY.indexOf(b.severity) || a.port - b.port;
    });
  }

  /* ---------------------------------------------------------------- *
   * Shell
   * ---------------------------------------------------------------- */

  function render() {
    if (state.selected && !state.model.byId.has(state.selected)) {
      state.selected = "";
    }
    renderShell();
    ({ topology: renderArchitecture, findings: renderFindings, campaigns: renderCampaigns, posture: renderEndpoints, remediation: renderOrders, automation: renderAutomation, enroll: renderEnroll, access: renderAccess })[state.view]();
    renderInspector();
    renderOpenSheets();
    tickAges();
  }

  function renderShell() {
    document.querySelectorAll(".tab").forEach(function (t) {
      const on = t.getAttribute("data-view") === state.view;
      t.classList.toggle("is-active", on);
      t.setAttribute("aria-current", on ? "page" : "false");
    });
    VIEWS.forEach(function (v) {
      $("view-" + v).hidden = v !== state.view;
    });

    const open = state.model.open.length;
    $("tab-findings-count").hidden = !open;
    setText($("tab-findings-count"), String(open));
    const flying = state.model.inFlight.length;
    $("tab-orders-count").hidden = !flying;
    setText($("tab-orders-count"), String(flying));
    const running = state.data.campaigns.filter(isRunning).length;
    $("tab-campaigns-count").hidden = !running;
    setText($("tab-campaigns-count"), String(running));

    const pill = $("control-mode-badge");
    pill.classList.toggle("is-active", state.canDispatch);
    pill.title = modeCopy(state.canDispatch);
    setHTML($("control-mode-icon"), icon(state.canDispatch ? "bolt" : "lock"));
    setText($("control-mode-text"), state.canDispatch ? "Active control" : "Offline signing");

    const live = stream.status === "live" && !state.syncError;
    const label = !state.lastSync || (!state.syncError && (stream.status === "off" || stream.status === "connecting")) ? "Connecting" : live ? "Live · SSE" : state.syncError || stream.status === "retry" ? "Reconnecting" : "Polling";
    $("sync-dot").className = "dot " + (live ? "dot-emerald is-pulsing" : state.lastSync && label !== "Connecting" ? "dot-amber" : "dot-muted");
    setText($("sync-text"), label);
    const note = {
      "Live · SSE": "Updates arrive as they happen.",
      Reconnecting: state.syncError ? "Not syncing: " + state.syncError + "." : "The live feed dropped. Checking for changes every few seconds until it is back.",
      Polling: "The live feed is unavailable. Checking for changes every few seconds.",
      Connecting: "Opening the live feed.",
    }[label];
    $("sync-btn").title = note + (state.lastSync ? " Last synced " + new Date(state.lastSync).toLocaleTimeString() + "." : "") + " Click to sync now.";
    setAttr($("sync-btn"), "aria-label", label + ". Sync now");
  }

  function setView(view, keepHash) {
    closeSelect();
    state.view = VIEWS.indexOf(view) === -1 ? "topology" : view;
    if (state.view !== "topology") {
      state.selected = "";
    }
    if (!keepHash) {
      window.history.replaceState(null, "", state.view === "topology" ? window.location.pathname : "#" + state.view);
    }
    hideTip();
    render();
    const tab = document.querySelector(".tab.is-active");
    if (tab) {
      tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }

  /* ---------------------------------------------------------------- *
   * Architecture: cards
   * ---------------------------------------------------------------- */

  function cardTitle(id, text, mono) {
    return h`<button type="button" class="card-title ${mono ? "mono" : ""}" data-act="select" data-id="${id}" data-fk="card-${id}" title="${text}">${text}</button>`;
  }

  function cardClass(id, extra) {
    return ["card", extra, id === state.selected ? "is-selected" : ""].filter(Boolean).join(" ");
  }

  function hostCard(n) {
    const online = isOnline(n.seen);
    const mode = !n.caps ? "" : n.caps.readOnly ? badge("muted", "Read-only", "This machine reports, but never applies orders") : badge("violet", "Active", "This machine applies signed orders its allowlist permits");
    const issues = [n.exposed.length ? h`<span class="tone-text-rose">${n.exposed.length} exposed</span>` : "", n.drifted.length ? h`<span class="tone-text-amber">${n.drifted.length} drift</span>` : ""];
    let foot;
    if (n.inFlight.length) {
      foot = h`<span class="card-status tone-text-violet"><span class="spinner"></span>${n.inFlight[0].title}</span>`;
    } else if (!online) {
      foot = h`<span class="card-status tone-text-amber">${icon("alert")}Offline</span>${issues}`;
    } else if (n.exposed.length || n.drifted.length) {
      foot = h`<span class="card-status tone-text-${n.exposed.length ? "rose" : "amber"}">${icon("alert")}</span>${issues}`;
    } else {
      foot = h`<span class="card-status tone-text-emerald">${icon("check")}${n.reports.length ? "Healthy" : "Online"}</span>`;
    }
    const meta = [n.name === n.agentId ? "" : n.agentId, n.os].filter(Boolean).join(" · ");
    return h`<article class="${cardClass(n.id, n.inFlight.length ? "is-flying" : "")}">
      <header class="card-head"><span class="card-icon">${icon("server")}</span>${cardTitle(n.id, n.name)}${mode}${dot(online)}</header>
      <p class="card-meta">${meta}</p>
      ${n.k8s ? h`<p class="card-k8s">${k8sPill(n.k8s)}<span>${plural((n.k8s.pods || []).length, "pod")}</span></p>` : ""}
      ${n.ports.length ? portChips(n.ports, n.id, 14) : h`<p class="card-empty">${n.inventory ? "No listening ports" : "Waiting for its first inventory"}</p>`}
      <footer class="card-foot">${foot}<span class="push">${ago(n.seen)}</span></footer>
    </article>`;
  }

  function k8sPill(k) {
    return h`<span class="badge tone-violet k8s-pill" title="Kubernetes cluster ${k.cluster_name}">${icon("helm")}<span>K8s · ${k.cluster_name}</span></span>`;
  }

  function serverCard() {
    const m = state.model;
    return h`<article class="${cardClass("server", "card-server")}">
      <header class="card-head"><span class="card-icon card-icon-violet">${icon("shieldcheck")}</span>${cardTitle("server", "vauban-server")}<span class="dot ${state.syncError ? "dot-amber" : "dot-emerald is-pulsing"}"></span></header>
      <p class="card-meta">TLS 1.3 mTLS</p>
      <div class="chips">${state.canDispatch ? badge("violet", "Active control", "", "bolt") : badge("muted", "Offline signing", "", "lock")}</div>
      <footer class="card-foot"><span>${plural(m.hosts.length, "host")} · ${plural(m.sappers.length, "auditor")}</span>${m.inFlight.length ? h`<span class="push tone-text-violet">${plural(m.inFlight.length, "order")} in flight</span>` : ""}</footer>
    </article>`;
  }

  function sapperCard(n) {
    const online = isOnline(n.seen);
    return h`<article class="${cardClass(n.id, "")}">
      <header class="card-head"><span class="card-icon">${icon("radar")}</span>${cardTitle(n.id, n.agentId)}${dot(online)}</header>
      <p class="card-meta">${plural(n.reports.length, "report")} · Outside</p>
      <footer class="card-foot"><span class="card-status tone-text-${online ? "emerald" : "amber"}">${icon(online ? "check" : "alert")}${online ? "Online" : "Offline"}</span><span class="push">${ago(n.seen)}</span></footer>
    </article>`;
  }

  function targetCard(n) {
    return h`<article class="${cardClass(n.id, "card-dashed")}">
      <header class="card-head"><span class="card-icon">${icon("globe")}</span>${cardTitle(n.id, n.name, true)}</header>
      <p class="card-meta">Outside · unmapped</p>
      ${portChips(n.ports, n.id, 8)}
    </article>`;
  }

  function enrollButton(fk) {
    return h`<button type="button" class="btn btn-sm" data-act="view" data-view="enroll" data-fk="${fk}">${icon("enroll")}Enroll an agent</button>`;
  }

  function hintCard(ico, title, text) {
    return h`<article class="card card-dashed"><header class="card-head"><span class="card-icon">${icon(ico)}</span><b>${title}</b></header><p class="card-empty">${text}</p>${enrollButton("hint-" + ico)}</article>`;
  }

  /* ---------------------------------------------------------------- *
   * Architecture: layout
   * ---------------------------------------------------------------- */

  const SIZE = { host: 324, server: 268, sapper: 244, target: 244 };
  const GAP_Y = 40;
  const GAP_COL = 72;
  const SERVER_X = SIZE.sapper + 128;
  const HOSTS_X = SERVER_X + SIZE.server + 176;

  function loadPositions() {
    const out = {};
    try {
      const raw = JSON.parse(window.localStorage.getItem(LAYOUT_KEY) || "{}");
      Object.keys(raw).forEach(function (k) {
        if (Number.isFinite(raw[k].x) && Number.isFinite(raw[k].y)) {
          out[k] = { x: raw[k].x, y: raw[k].y };
        }
      });
    } catch (_) {
      /* Unreadable layout: fall back to automatic. */
    }
    return out;
  }

  function savePositions() {
    try {
      window.localStorage.setItem(LAYOUT_KEY, JSON.stringify(canvas.positions));
    } catch (_) {
      /* Private mode or full storage: the layout just won't persist. */
    }
  }

  function stageSize() {
    const r = $("stage").getBoundingClientRect();
    return { w: r.width || 1200, h: r.height || 700 };
  }

  function canvasNodes() {
    const m = state.model;
    const list = [];
    const add = function (id, type, html) {
      list.push({ id: id, type: type, html: html, w: SIZE[type] });
    };
    m.sappers.forEach(function (n) {
      add(n.id, "sapper", sapperCard(n));
    });
    if (state.loaded && !m.sappers.length) {
      add("hint:sapper", "sapper", hintCard("radar", "No auditor yet", "Run sapper somewhere outside your network to see what is reachable."));
    }
    m.targets.forEach(function (n) {
      add(n.id, "target", targetCard(n));
    });
    if (state.loaded) {
      add("server", "server", serverCard());
    }
    m.hosts.forEach(function (n) {
      add(n.id, "host", hostCard(n));
    });
    if (state.loaded && !m.hosts.length) {
      add("hint:host", "host", hintCard("server", "No machines yet", "Install starfort on a machine. It appears here on its first check-in."));
    }
    return list;
  }

  function ofType(nodes, type) {
    return nodes.filter(function (n) {
      return n.type === type;
    });
  }

  function stackHeight(nodes) {
    return nodes.reduce(function (a, n) {
      return a + n.h + GAP_Y;
    }, -GAP_Y);
  }

  // Outside on the left, control plane in the middle, machines on the right. The machine
  // grid takes however many columns keep the whole picture largest on this screen.
  function autoLayout(nodes) {
    const size = stageSize();
    const hosts = ofType(nodes, "host");
    const server = ofType(nodes, "server");
    const sappers = ofType(nodes, "sapper");
    const targets = ofType(nodes, "target");
    canvas.vertical = size.w < 720;
    nodes.forEach(function (n) {
      n.col = 0;
      n.auto = true;
    });

    if (canvas.vertical) {
      let y = 0;
      sappers.concat(server, hosts, targets).forEach(function (n) {
        n.x = -n.w / 2;
        n.y = y;
        y += n.h + GAP_Y;
      });
      return;
    }

    let best = null;
    for (let cols = 1; cols <= Math.min(5, hosts.length); cols++) {
      const rows = [];
      for (let i = 0; i < hosts.length; i += cols) {
        rows.push({ nodes: hosts.slice(i, i + cols), h: Math.max(...hosts.slice(i, i + cols).map((n) => n.h)) });
      }
      const height = stackHeight(rows);
      const width = HOSTS_X + cols * SIZE.host + (cols - 1) * GAP_COL;
      const scale = Math.min(1, (size.w - 112) / width, (size.h - 128) / height);
      if (!best || scale > best.scale + 0.02) {
        best = { rows: rows, height: height, scale: scale };
      }
    }
    let y = best ? -best.height / 2 : 0;
    (best ? best.rows : []).forEach(function (row) {
      row.nodes.forEach(function (n, c) {
        n.x = HOSTS_X + c * (SIZE.host + GAP_COL);
        n.y = y;
        n.col = c;
      });
      y += row.h + GAP_Y;
    });

    const outside = sappers.concat(targets);
    y = -stackHeight(outside) / 2;
    outside.forEach(function (n) {
      n.x = 0;
      n.y = y;
      y += n.h + GAP_Y;
    });
    server.forEach(function (n) {
      n.x = SERVER_X;
      n.y = -n.h / 2;
    });

    nodes.forEach(function (n) {
      const saved = canvas.positions[n.id];
      if (saved) {
        n.x = saved.x;
        n.y = saved.y;
        n.auto = false;
      }
    });
  }

  /* ---------------------------------------------------------------- *
   * Architecture: connection flows
   * ---------------------------------------------------------------- */

  function midY(n) {
    return n.y + n.h / 2;
  }

  function midX(n) {
    return n.x + n.w / 2;
  }

  // "M", 1, 2 -> "M 1 2" with sane precision.
  function pathD(...parts) {
    return parts
      .map(function (p) {
        return typeof p === "number" ? Math.round(p * 10) / 10 : p;
      })
      .join(" ");
  }

  function roundPath(pts, radius) {
    const parts = ["M", pts[0][0], pts[0][1]];
    for (let i = 1; i < pts.length - 1; i++) {
      const [a, b, c] = [pts[i - 1], pts[i], pts[i + 1]];
      const ab = Math.hypot(b[0] - a[0], b[1] - a[1]);
      const bc = Math.hypot(c[0] - b[0], c[1] - b[1]);
      const r = Math.min(radius, ab / 2, bc / 2);
      if (r < 1) {
        continue;
      }
      parts.push("L", b[0] - ((b[0] - a[0]) / ab) * r, b[1] - ((b[1] - a[1]) / ab) * r);
      parts.push("Q", b[0], b[1], b[0] + ((c[0] - b[0]) / bc) * r, b[1] + ((c[1] - b[1]) / bc) * r);
    }
    const end = pts[pts.length - 1];
    return pathD(...parts, "L", end[0], end[1]);
  }

  // Path drawn agent -> server, the direction the mTLS connection is really opened.
  function pullPath(n, server, slot) {
    if (canvas.vertical) {
      if (n.type === "sapper") {
        return pathD("M", midX(n), n.y + n.h, "L", midX(server), server.y - 3);
      }
      const lane = SIZE.host / 2 + 14;
      return roundPath([[n.x + n.w, n.y + 34], [lane, n.y + 34], [lane, midY(server)], [server.x + server.w + 3, midY(server)]], 12);
    }
    const sy = midY(server) + slot;
    const right = server.x + server.w + 3;
    if (n.auto && server.auto && n.col > 0) {
      // Later columns run between the rows and join a shared bus, never behind a card.
      const lane = n.y - GAP_Y / 2;
      const gutter = n.x - GAP_COL / 2;
      const bus = right + 72;
      return roundPath([[n.x, n.y + 34], [gutter, n.y + 34], [gutter, lane], [bus, lane], [bus, sy], [right, sy]], 16);
    }
    const dx = midX(n) - midX(server);
    if (Math.abs(dx) > (n.w + server.w) / 2) {
      const fromRight = dx > 0;
      const x1 = fromRight ? n.x : n.x + n.w;
      const x2 = fromRight ? right : server.x - 3;
      const bend = Math.max(36, Math.abs(x1 - x2) / 2) * (fromRight ? -1 : 1);
      return pathD("M", x1, midY(n), "C", x1 + bend, midY(n), x2 - bend, sy, x2, sy);
    }
    const below = midY(n) > midY(server);
    const y1 = below ? n.y : n.y + n.h;
    const y2 = below ? server.y + server.h + 3 : server.y - 3;
    const bend = Math.max(24, Math.abs(y1 - y2) / 2) * (below ? -1 : 1);
    return pathD("M", midX(n), y1, "C", midX(n), y1 + bend, midX(server), y2 - bend, midX(server), y2);
  }

  // Path drawn sapper -> machine, arcing clear of the control plane it does not go through.
  function probePath(s, n, server, lift) {
    if (canvas.vertical) {
      const lane = -SIZE.host / 2 - 14;
      return {
        d: roundPath([[s.x, midY(s)], [lane, midY(s)], [lane, n.y + 34], [n.x - 3, n.y + 34]], 12),
        x: midX(n),
        y: n.y - GAP_Y / 2,
      };
    }
    if (Math.abs(midX(s) - midX(n)) < (s.w + n.w) / 2) {
      const below = n.y > s.y;
      const y1 = below ? s.y + s.h : s.y;
      const y2 = below ? n.y - 3 : n.y + n.h + 3;
      const mid = (y1 + y2) / 2;
      return { d: pathD("M", midX(s), y1, "C", midX(s), mid, midX(n), mid, midX(n), y2), x: (midX(s) + midX(n)) / 2, y: mid };
    }
    const cx = midX(server);
    if (n.x < cx || s.x + s.w > cx) {
      // Dragged somewhere unusual: a plain curve is clearer than an arc.
      const toRight = n.x > s.x;
      const x1 = toRight ? s.x + s.w : s.x;
      const x2 = toRight ? n.x - 3 : n.x + n.w + 3;
      const bend = toRight ? 80 : -80;
      return { d: pathD("M", x1, midY(s), "C", x1 + bend, midY(s), x2 - bend, midY(n), x2, midY(n)), x: (x1 + x2) / 2, y: (midY(s) + midY(n)) / 2 };
    }
    const over = midY(n) <= midY(server) + 1;
    const apex = over ? Math.min(server.y, s.y) - 44 - lift : Math.max(server.y + server.h, s.y + s.h) + 44 + lift;
    const x1 = s.x + s.w;
    const y1 = over ? s.y + 30 : s.y + s.h - 30;
    const arc = ["M", x1, y1, "C", x1 + 70, y1, cx - 150, apex, cx, apex];
    if (n.auto && server.auto && n.col > 0) {
      const lane = n.y - GAP_Y / 2 + 7;
      const stop = HOSTS_X - 20;
      const drop = n.x + 40;
      arc.push("S", stop - 90, lane, stop, lane, "L", drop - 16, lane, "Q", drop, lane, drop, n.y - 3);
    } else {
      arc.push("S", n.x - Math.min(90, (n.x - cx) / 2), n.y + 34, n.x - 3, n.y + 34);
    }
    return { d: pathD(...arc), x: cx, y: apex };
  }

  function buildEdges() {
    const m = state.model;
    const server = canvas.nodes.get("server");
    const edges = [];
    if (!server) {
      return edges;
    }

    // Fan connections out along the server's edge so they stay distinguishable.
    [m.hosts, m.sappers].forEach(function (agents) {
      const group = agents.slice().sort(function (a, b) {
        return midY(canvas.nodes.get(a.id)) - midY(canvas.nodes.get(b.id));
      });
      const step = group.length > 1 ? Math.min(18, (server.h - 44) / (group.length - 1)) : 0;
      group.forEach(function (n, i) {
        const flying = n.inFlight && n.inFlight.length;
        edges.push({
          id: "pull:" + n.id,
          kind: "pull",
          nodes: [n.id, "server"],
          d: pullPath(canvas.nodes.get(n.id), server, (i - (group.length - 1) / 2) * step),
          cls: (isOnline(n.seen) ? "" : "is-off") + (flying ? " is-flying" : ""),
        });
      });
    });

    let up = 0;
    let down = 0;
    m.hosts.concat(m.targets).forEach(function (n) {
      const node = canvas.nodes.get(n.id);
      const bySapper = new Map();
      n.ports.forEach(function (p) {
        if (p.outside) {
          const key = "sapper:" + p.outside.sapper;
          bySapper.set(key, (bySapper.get(key) || []).concat(p));
        }
      });
      bySapper.forEach(function (ports, sapperId) {
        const s = canvas.nodes.get(sapperId);
        if (!s) {
          return;
        }
        const exposed = ports.filter(function (p) {
          return p.kind === "exposure";
        });
        const drift = ports.some(function (p) {
          return p.drift;
        });
        const host = n.type === "host";
        const lift = exposed.length && host ? 34 * (midY(node) <= midY(server) + 1 ? up++ : down++) : 0;
        const path = probePath(s, node, server, lift);
        const names = exposed.slice(0, 3).map(function (p) {
          return ":" + p.port;
        });
        edges.push({
          id: "probe:" + sapperId + ">" + n.id,
          kind: exposed.length ? "exposed" : drift ? "drift" : "probe",
          nodes: [sapperId, n.id],
          d: path.d,
          cls: "",
          label: exposed.length && host ? names.join(" ") + (exposed.length > 3 ? " +" + (exposed.length - 3) : "") + " open to outside" : "",
          x: path.x,
          y: path.y,
        });
      });
    });
    return edges;
  }

  // Keyed child sync: keeps elements (and their running animations) across polls.
  function syncLayer(layer, items, create, update) {
    const old = new Map();
    Array.from(layer.children).forEach(function (el) {
      old.set(el.getAttribute("data-key"), el);
    });
    items.forEach(function (it) {
      let el = old.get(it.id);
      if (el) {
        old.delete(it.id);
      } else {
        layer.insertAdjacentHTML("beforeend", toHTML(create(it)));
        el = layer.lastElementChild;
        el.setAttribute("data-key", it.id);
      }
      update(el, it);
    });
    old.forEach(function (el) {
      el.remove();
    });
  }

  const EDGE_ARROW = { pull: "url(#arrow-pull)", exposed: "url(#arrow-exposed)", drift: "url(#arrow-probe)", probe: "url(#arrow-probe)" };

  function drawEdges() {
    const edges = buildEdges();
    canvas.edges = new Map(
      edges.map(function (e) {
        return [e.id, e];
      })
    );
    $("layer-pulses").querySelectorAll("[data-edge]").forEach(function (el) {
      const e = canvas.edges.get(el.getAttribute("data-edge"));
      if (e) {
        setAttr(el, "d", e.d); // packets in flight follow a card being dragged
      }
    });
    const focus = canvas.hovered || state.selected;
    const tracing = canvas.nodes.has(focus) && focus !== "server";
    const focusClass = function (e) {
      return !tracing ? "" : e.nodes.indexOf(focus) !== -1 ? " is-lit" : " is-dim";
    };
    syncLayer(
      $("layer-edges"),
      edges,
      function () {
        return h`<g><path class="track"/><path class="flow"/></g>`;
      },
      function (el, e) {
        setAttr(el, "class", "edge edge-" + e.kind + " " + e.cls + focusClass(e));
        setAttr(el.firstElementChild, "d", e.d);
        setAttr(el.firstElementChild, "marker-end", EDGE_ARROW[e.kind]);
        setAttr(el.lastElementChild, "d", e.d);
      }
    );
    syncLayer(
      $("layer-labels"),
      edges.filter(function (e) {
        return e.label;
      }),
      function () {
        return h`<g><rect height="24" y="-12" rx="12"/><text text-anchor="middle" y="4"></text></g>`;
      },
      function (el, e) {
        setAttr(el, "class", "beam-label" + focusClass(e));
        setAttr(el, "transform", "translate(" + e.x + " " + e.y + ")");
        const text = el.lastElementChild;
        if (text.textContent !== e.label) {
          text.textContent = e.label;
          const w = Math.ceil(text.getComputedTextLength()) + 24;
          setAttr(el.firstElementChild, "width", w);
          setAttr(el.firstElementChild, "x", -w / 2);
        }
      }
    );
  }

  function placeNode(n) {
    setAttr(n.el, "transform", "translate(" + n.x + " " + n.y + ")");
  }

  function renderCanvas() {
    const list = canvasNodes();
    syncLayer(
      $("layer-nodes"),
      list,
      function (n) {
        return h`<g data-node="${n.id}" class="node"><foreignObject width="${n.w}" height="400"><div class="card-slot"></div></foreignObject></g>`;
      },
      function (el, n) {
        const slot = el.querySelector(".card-slot");
        setHTML(slot, n.html);
        n.el = el;
        n.h = slot.offsetHeight || 170;
        setAttr(el.firstElementChild, "height", n.h);
      }
    );
    autoLayout(list);
    const held = canvas.drag && canvas.drag.moved && canvas.nodes.get(canvas.drag.id);
    list.forEach(function (n) {
      if (held && held.id === n.id) {
        n.x = held.x;
        n.y = held.y;
        n.auto = false;
      }
      placeNode(n);
    });
    canvas.nodes = new Map(
      list.map(function (n) {
        return [n.id, n];
      })
    );
    drawEdges();

    const signature = Array.from(canvas.nodes.keys()).join("|");
    if (state.loaded && signature !== canvas.signature) {
      const first = !canvas.signature;
      canvas.signature = signature;
      if (first || !canvas.touched) {
        fitView(!first);
      }
    }
  }

  /* ---------------------------------------------------------------- *
   * Architecture: event packets
   * ---------------------------------------------------------------- */

  const MAX_PACKETS = 14;

  // One event becomes hops along real connections and a ring where each one lands.
  function planEvent(ev) {
    const m = state.model;
    const agent = ev.agent_id ? nodeForAgent(ev.agent_id) : null;
    const target = nodeForTarget(ev.target_host);
    const host = target || (agent && agent.type === "host" ? agent : null);
    const pull = function (n, opts) {
      return Object.assign({ edge: "pull:" + n.id }, opts);
    };
    const probes = Array.from(canvas.edges.values()).filter(function (e) {
      return host && e.id.indexOf("probe:") === 0 && e.nodes[1] === host.id && (!agent || agent.type !== "sapper" || e.nodes[0] === agent.id);
    });
    const probe = function (back) {
      return probes.map(function (e) {
        return { edge: e.id, back: back };
      });
    };
    const sappers = m.sappers.filter(function (s) {
      return isOnline(s.seen);
    });

    switch (ev.type) {
      case "job_enqueued":
      case "schedule_triggered":
        return {
          tone: "violet",
          hops: sappers.map(function (s) {
            return pull(s, { back: true });
          }),
          rings: ["server"],
          late: sappers.map(function (s) {
            return s.id;
          }),
        };
      case "report_received": {
        const from = agent && agent.type === "sapper" ? [pull(agent, { late: probes.length > 0 })] : [];
        return { tone: "sky", hops: probe(true).concat(from), rings: host ? [host.id] : [], late: ["server"] };
      }
      case "task_dispatched":
        return host && { tone: "violet", hops: [pull(host, { back: true })], rings: ["server"], late: [host.id] };
      case "task_completed":
        return host && { tone: eventFailed(ev) ? "rose" : "emerald", hops: [pull(host)], rings: [host.id], late: ["server"] };
      case "finding_opened":
        return host && { tone: "rose", hops: probe(false), rings: [], late: [host.id] };
      case "finding_resolved":
        return host && { tone: "emerald", hops: probe(false), rings: [], late: [host.id] };
      case "campaign_started":
        return { tone: "violet", hops: [], rings: ["server"].concat(host ? [host.id] : []), late: [] };
      case "campaign_completed":
        return {
          tone: "emerald",
          hops: (host && host.type === "host" ? [pull(host)] : []).concat(
            sappers.map(function (s) {
              return pull(s);
            })
          ),
          rings: [],
          late: ["server"],
        };
      case "agent_enrolled":
        return { tone: "emerald", hops: agent ? [pull(agent)] : [], rings: agent ? [agent.id] : [], late: ["server"] };
      default:
        return null;
    }
  }

  function animateEvent(ev) {
    if (!canvasShown() || document.hidden || !state.loaded) {
      return;
    }
    const plan = planEvent(ev);
    const layer = $("layer-pulses");
    if (!plan || layer.childElementCount >= MAX_PACKETS) {
      return;
    }
    const still = reducedMotion.matches;
    const ring = function (id, late) {
      const n = canvas.nodes.get(id);
      return n ? h`<rect class="ring ${late && !still ? "is-late" : ""}" x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="12"/>` : "";
    };
    const hops = still
      ? []
      : plan.hops.map(function (hop) {
          const e = canvas.edges.get(hop.edge);
          const cls = (hop.back ? "is-back" : "") + (hop.late ? " is-late" : "");
          return e ? h`<g class="packet ${cls}"><path class="packet-glow" pathLength="1000" data-edge="${e.id}" d="${e.d}"/><path class="packet-core" pathLength="1000" data-edge="${e.id}" d="${e.d}"/></g>` : "";
        });
    const rings = plan.rings.map(function (id) {
      return ring(id, false);
    });
    const late = plan.late.map(function (id) {
      return ring(id, true);
    });
    layer.insertAdjacentHTML("beforeend", toHTML(h`<g class="tone-${plan.tone} ${still ? "is-still" : ""}">${rings}${late}${hops}</g>`));
    const el = layer.lastElementChild;
    window.setTimeout(function () {
      el.remove();
    }, 2600);
  }

  /* ---------------------------------------------------------------- *
   * Architecture: viewport
   * ---------------------------------------------------------------- */

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  function clampZoom(k) {
    return Math.max(0.3, Math.min(2, k));
  }

  function applyTransform() {
    const t = canvas.transform;
    const v = "translate(" + t.x.toFixed(2) + " " + t.y.toFixed(2) + ") scale(" + t.k.toFixed(4) + ")";
    $("map-viewport").setAttribute("transform", v);
    $("dot-grid").setAttribute("patternTransform", v);
  }

  function tween(ms, step) {
    window.cancelAnimationFrame(canvas.tween);
    if (reducedMotion.matches || !ms) {
      step(1);
      return;
    }
    const t0 = performance.now();
    const frame = function (now) {
      const p = Math.min(1, Math.max(0, (now - t0) / ms));
      step(1 - Math.pow(1 - p, 3));
      if (p < 1) {
        canvas.tween = window.requestAnimationFrame(frame);
      }
    };
    canvas.tween = window.requestAnimationFrame(frame);
  }

  function moveView(to, animate) {
    const from = Object.assign({}, canvas.transform);
    tween(animate ? 280 : 0, function (p) {
      canvas.transform = {
        x: from.x + (to.x - from.x) * p,
        y: from.y + (to.y - from.y) * p,
        k: from.k + (to.k - from.k) * p,
      };
      applyTransform();
    });
  }

  // Canvas width not covered by the inspector.
  function freeWidth(size) {
    return state.selected && size.w >= 1000 ? size.w - 452 : size.w;
  }

  function canvasShown() {
    return state.view === "topology" && state.archMode === "canvas";
  }

  function fitView(animate) {
    if (!canvas.nodes.size || !canvasShown()) {
      return;
    }
    const size = stageSize();
    const w = freeWidth(size);
    const boxes = Array.from(canvas.nodes.values(), function (n) {
      return [n.x, n.y, n.x + n.w, n.y + n.h];
    });
    buildEdges().forEach(function (e) {
      if (e.label) {
        boxes.push([e.x - 80, e.y - 14, e.x + 80, e.y + 14]);
      }
    });
    const x1 = Math.min(...boxes.map((b) => b[0]));
    const y1 = Math.min(...boxes.map((b) => b[1]));
    const x2 = Math.max(...boxes.map((b) => b[2]));
    const y2 = Math.max(...boxes.map((b) => b[3]));
    canvas.touched = false;
    if (canvas.vertical) {
      const k = Math.min(1, (w - 16) / (x2 - x1 + 36));
      moveView({ x: w / 2 - ((x1 + x2) / 2) * k, y: 68 - y1 * k, k: k }, animate);
      return;
    }
    const left = 72;
    const room = w - left - 40;
    const k = Math.max(0.3, Math.min(1.1, room / (x2 - x1), (size.h - 128) / (y2 - y1)));
    moveView({ x: left + room / 2 - ((x1 + x2) / 2) * k, y: size.h / 2 - ((y1 + y2) / 2) * k, k: k }, animate);
  }

  function zoomAt(cx, cy, factor, animate) {
    const t = canvas.transform;
    const k = clampZoom(t.k * factor);
    canvas.touched = true;
    moveView({ x: cx - ((cx - t.x) / t.k) * k, y: cy - ((cy - t.y) / t.k) * k, k: k }, animate);
  }

  function zoomStep(factor) {
    const s = stageSize();
    zoomAt(freeWidth(s) / 2, s.h / 2, factor, true);
  }

  // Pan just enough that a card is not hidden behind the inspector or off screen.
  function reveal(id) {
    const n = canvas.nodes.get(id);
    if (!n || !canvasShown()) {
      return;
    }
    const size = stageSize();
    const t = canvas.transform;
    const right = freeWidth(size) - 24;
    const bottom = size.h - 56;
    const x = n.x * t.k + t.x;
    const y = n.y * t.k + t.y;
    const dx = canvas.vertical ? 0 : Math.max(Math.min(0, right - (x + n.w * t.k)), 68 - x);
    const dy = Math.max(Math.min(0, bottom - (y + n.h * t.k)), 16 - y);
    if (dx || dy) {
      moveView({ x: t.x + dx, y: t.y + dy, k: t.k }, true);
    }
  }

  function setHover(id) {
    if (canvas.hovered !== id && !canvas.drag) {
      canvas.hovered = id;
      drawEdges();
    }
  }

  function bindCanvas() {
    const svg = $("supervision-svg");
    const local = function (ev) {
      const r = svg.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    };
    const nodeIdAt = function (target) {
      const el = target.closest("[data-node]");
      return el ? el.getAttribute("data-node") : "";
    };
    const spread = function () {
      const [a, b] = Array.from(canvas.pointers.values());
      return Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
    };

    svg.addEventListener("pointerdown", function (ev) {
      if (ev.pointerType === "mouse" && ev.button !== 0) {
        return;
      }
      window.cancelAnimationFrame(canvas.tween);
      canvas.suppressClick = false;
      const p = local(ev);
      canvas.pointers.set(ev.pointerId, p);
      if (canvas.pointers.size === 2) {
        const [a, b] = Array.from(canvas.pointers.values());
        canvas.drag = null;
        canvas.pinch = { dist: spread(), t: Object.assign({}, canvas.transform), cx: (a.x + b.x) / 2, cy: (a.y + b.y) / 2 };
        return;
      }
      // Touch always pans, so a thumb on a card can still scroll the canvas.
      const node = ev.pointerType !== "touch" && !canvas.vertical ? canvas.nodes.get(nodeIdAt(ev.target)) : null;
      canvas.drag = {
        pointer: ev.pointerId,
        id: node ? node.id : "",
        start: p,
        ox: node ? node.x : canvas.transform.x,
        oy: node ? node.y : canvas.transform.y,
        moved: false,
      };
    });

    svg.addEventListener("pointermove", function (ev) {
      if (!canvas.pointers.has(ev.pointerId)) {
        if (ev.pointerType === "mouse") {
          setHover(nodeIdAt(ev.target));
        }
        return;
      }
      const p = local(ev);
      canvas.pointers.set(ev.pointerId, p);
      if (canvas.pinch && canvas.pointers.size === 2) {
        const z = canvas.pinch;
        const k = clampZoom((z.t.k * spread()) / z.dist);
        canvas.transform = { k: k, x: z.cx - ((z.cx - z.t.x) / z.t.k) * k, y: z.cy - ((z.cy - z.t.y) / z.t.k) * k };
        canvas.touched = true;
        canvas.suppressClick = true;
        applyTransform();
        return;
      }
      const g = canvas.drag;
      if (!g || g.pointer !== ev.pointerId) {
        return;
      }
      const dx = p.x - g.start.x;
      const dy = p.y - g.start.y;
      if (!g.moved) {
        if (Math.hypot(dx, dy) < 5) {
          return;
        }
        g.moved = true;
        canvas.suppressClick = true;
        svg.setPointerCapture(ev.pointerId);
        svg.classList.add(g.id ? "is-dragging" : "is-panning");
        const lifted = g.id && canvas.nodes.get(g.id);
        if (lifted) {
          $("layer-nodes").append(lifted.el); // SVG paints in document order
        }
      }
      canvas.touched = true;
      if (!g.id) {
        canvas.transform.x = g.ox + dx;
        canvas.transform.y = g.oy + dy;
        applyTransform();
        return;
      }
      const n = canvas.nodes.get(g.id);
      if (n) {
        n.x = g.ox + dx / canvas.transform.k;
        n.y = g.oy + dy / canvas.transform.k;
        n.auto = false;
        placeNode(n);
        drawEdges();
      }
    });

    const end = function (ev) {
      if (!canvas.pointers.delete(ev.pointerId)) {
        return;
      }
      canvas.pinch = null;
      const g = canvas.drag;
      if (!g || g.pointer !== ev.pointerId) {
        return;
      }
      canvas.drag = null;
      svg.classList.remove("is-dragging", "is-panning");
      const n = g.moved && g.id && canvas.nodes.get(g.id);
      if (n) {
        // Settle onto the dot grid.
        const from = { x: n.x, y: n.y };
        const to = { x: Math.round(n.x / 12) * 12, y: Math.round(n.y / 12) * 12 };
        canvas.positions[g.id] = to;
        savePositions();
        tween(140, function (p) {
          const cur = canvas.nodes.get(g.id);
          if (cur) {
            cur.x = from.x + (to.x - from.x) * p;
            cur.y = from.y + (to.y - from.y) * p;
            placeNode(cur);
            drawEdges();
          }
        });
      }
    };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);
    svg.addEventListener("pointerleave", function () {
      setHover("");
    });

    // A drag must not also count as a click on whatever is under the pointer.
    svg.addEventListener(
      "click",
      function (ev) {
        if (canvas.suppressClick) {
          canvas.suppressClick = false;
          ev.stopPropagation();
          ev.preventDefault();
        } else if (!ev.target.closest("[data-act]")) {
          const id = nodeIdAt(ev.target);
          select(state.model.byId.has(id) ? id : "");
        }
      },
      true
    );

    svg.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        const unit = ev.deltaMode === 1 ? 18 : ev.deltaMode === 2 ? 400 : 1;
        if (ev.ctrlKey || ev.metaKey) {
          const p = local(ev);
          zoomAt(p.x, p.y, Math.exp(-Math.max(-60, Math.min(60, ev.deltaY * unit)) * 0.004), false);
          return;
        }
        const sideways = ev.shiftKey && !ev.deltaX;
        window.cancelAnimationFrame(canvas.tween);
        canvas.touched = true;
        canvas.transform.x -= (sideways ? ev.deltaY : ev.deltaX) * unit;
        canvas.transform.y -= (sideways ? 0 : ev.deltaY) * unit;
        applyTransform();
      },
      { passive: false }
    );

    svg.addEventListener("focusin", function (ev) {
      if (ev.target.matches(":focus-visible")) {
        reveal(nodeIdAt(ev.target));
      }
    });

    let last = { w: 0, h: 0 };
    new ResizeObserver(function () {
      const s = stageSize();
      if (!canvasShown() || !state.loaded || (Math.abs(s.w - last.w) < 1 && Math.abs(s.h - last.h) < 1)) {
        return;
      }
      last = s;
      const was = canvas.vertical;
      renderCanvas();
      tickAges();
      if (!canvas.touched || was !== canvas.vertical) {
        fitView(false);
      }
    }).observe($("stage"));
  }

  /* ---------------------------------------------------------------- *
   * Architecture: table and activity tray
   * ---------------------------------------------------------------- */

  function pressed(act, attr, value) {
    document.querySelectorAll('[data-act="' + act + '"]').forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute(attr) === value));
    });
  }

  function renderArchitecture() {
    const table = state.archMode === "table";
    $("stage").hidden = table;
    $("arch-table").hidden = !table;
    pressed("arch-mode", "data-mode", state.archMode);
    if (table) {
      renderTable();
    } else {
      renderCanvas();
    }
    renderTray();
  }

  function insideText(p) {
    if (!p.sockets.length) {
      return h`<span class="faint">Not listening</span>`;
    }
    const addrs = Array.from(
      new Set(
        p.sockets.map(function (s) {
          return isWildcard(s.local_address) ? "All interfaces" : s.local_address;
        })
      )
    );
    return h`<span class="${addrs[0] === "All interfaces" ? "" : "mono"}" title="${addrs.join(", ")}">${addrs[0]}${addrs.length > 1 ? " +" + (addrs.length - 1) : ""}</span>`;
  }

  function outsideText(p, host) {
    if (!p.outside) {
      // The API keeps only the latest report, and automatic re-checks probe fewer ports.
      return p.kind === "unprobed" && host && host.reports.length
        ? h`<span class="faint" title="The latest audit of this machine did not include this port">Not in last audit</span>`
        : h`<span class="faint">Not probed</span>`;
    }
    return p.outside.reachable
      ? h`<span class="tone-text-${p.allowed ? "emerald" : "rose"}" title="${p.outside.target}">Reachable${p.outside.latency ? " " + p.outside.latency + " ms" : ""}</span>`
      : h`<span class="tone-text-sky" title="${p.outside.error || p.outside.target}">No answer</span>`;
  }

  function kindBadge(p) {
    const k = PORT_KINDS[p.kind];
    return badge(k.tone, k.label);
  }

  function mapButton(target, fk) {
    return h`<button type="button" class="btn btn-sm" data-act="map-target" data-target="${target}" data-fk="${fk}">${icon("map")}Map to a machine</button>`;
  }

  function renderTable() {
    const filters = [["all", "All ports"], ["exposure", "Exposed"], ["drift", "Drift"], ["public", "Allowed"], ["filtered", "Shielded"]];
    const nodes = state.model.hosts.concat(state.model.targets);
    const match = function (p) {
      return state.portFilter === "all" || p.kind === state.portFilter || (state.portFilter === "drift" && p.drift);
    };
    const rows = nodes.map(function (n) {
      return n.ports.filter(match).map(function (p, i) {
        let controls = "";
        if (p.kind === "exposure") {
          controls = n.type === "host" ? h`<div class="actions actions-sm">${blockControl(n, p, "table")}${allowControl(n, p, "table")}</div>` : mapButton(n.name, "table-map-" + n.name + p.key);
        }
        return h`<tr class="${i === 0 ? "is-first" : ""}">
          <td data-label="Machine">${i === 0 ? h`<button type="button" class="link host-name" data-act="select" data-id="${n.id}" data-fk="table-${n.id}">${n.name}</button>` : h`<span class="repeat">${n.name}</span>`}</td>
          <td data-label="Port"><span class="mono">${p.port}/${p.proto}</span></td>
          <td data-label="Process">${p.process ? h`<span class="mono">${p.process}</span>` : h`<span class="faint">Unknown</span>`}</td>
          <td data-label="Inside">${insideText(p)}</td>
          <td data-label="Outside">${outsideText(p, n)}</td>
          <td data-label="Status">${kindBadge(p)}</td>
          <td class="cell-actions">${controls}</td>
        </tr>`;
      });
    });
    const any = rows.some(function (r) {
      return r.length;
    });
    const body = any
      ? h`<div class="table-wrap"><table class="table"><thead><tr><th>Machine</th><th>Port</th><th>Process</th><th>Inside</th><th>Outside</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div>`
      : nodes.length
        ? empty("table", "No ports match this filter", "Choose another status to see the rest.")
        : empty("table", "No machines yet", "Install starfort on a machine to see its ports here.");
    setHTML(
      $("arch-table"),
      h`<div class="table-tools"><div class="seg" role="group" aria-label="Port status">${filters.map(function (f) {
        return h`<button type="button" class="seg-btn" data-act="port-filter" data-filter="${f[0]}" data-fk="pf-${f[0]}" aria-pressed="${String(state.portFilter === f[0])}">${f[1]}</button>`;
      })}</div></div>${body}`
    );
  }

  function renderTray() {
    const running =
      state.model.inFlight.length +
      state.data.jobs.filter(function (j) {
        return j.status !== "completed";
      }).length;
    setHTML($("tray-count"), running ? h`<span class="spinner"></span>${running} running` : "");
    const note = !state.trayOpen && state.note;
    setHTML($("tray-note"), note ? h`<span class="dot dot-tone tone-${note.tone}"></span><span class="tray-note-text">${note.title}</span>` : "");
    $("tray").classList.toggle("has-note", Boolean(note));
    $("tray").classList.toggle("is-open", state.trayOpen);
    $("tray-toggle").setAttribute("aria-expanded", String(state.trayOpen));
    $("tray-body").hidden = !state.trayOpen;
    if (state.trayOpen) {
      const t = timeline(12, true);
      setHTML(
        $("tray-body"),
        t.total || state.events.length
          ? h`${feedHTML()}<ul class="orders-list">${t.html}</ul><button type="button" class="tray-more" data-act="view" data-view="remediation">Open full trail</button>`
          : empty("activity", "Nothing has run yet", "Orders and audits show up here with each step they reach.")
      );
    }
  }

  function feedHTML() {
    if (!state.events.length) {
      return "";
    }
    return h`<ul class="feed" aria-label="Live events">${state.events.slice(0, 8).map(function (e, i) {
      return h`<li class="feed-row"><span class="feed-icon tone-text-${e.tone}">${icon(e.icon)}</span><span class="feed-main">${e.node && state.model.byId.has(e.node) ? h`<button type="button" class="link host-name" data-act="select" data-id="${e.node}" data-fk="feed-${i}">${e.title}</button>` : h`<span>${e.title}</span>`}${e.detail ? h`<span class="feed-detail">${e.detail}</span>` : ""}</span>${ago(e.at)}</li>`;
    })}</ul>`;
  }

  /* ---------------------------------------------------------------- *
   * Inspector
   * ---------------------------------------------------------------- */

  function select(id, opts) {
    const o = opts || {};
    const changed = state.selected !== id;
    state.selected = id;
    if (changed) {
      state.policyDraft = null;
      state.invQuery = "";
      state.k8sQuery = "";
      state.inspTab = "ports";
    }
    if (o.query !== undefined) {
      state.k8sQuery = o.query;
    }
    state.inspTab = o.tab || state.inspTab;
    state.focusPort = o.port || "";
    canvas.hovered = "";
    render();
    if (changed) {
      $("insp-body").scrollTop = 0;
    }
    if (id) {
      reveal(id);
    }
    const row = o.port && $("insp-body").querySelector(".is-focus");
    if (row) {
      row.scrollIntoView({ block: "nearest" });
    }
  }

  function openInspector(id, opts) {
    if (state.view !== "topology") {
      setView("topology");
    }
    select(id, opts);
  }

  function renderInspector() {
    const el = $("node-inspector");
    const n = state.view === "topology" ? state.model.byId.get(state.selected) : null;
    const open = Boolean(n);
    el.classList.toggle("is-open", open);
    el.inert = !open;
    $("view-topology").classList.toggle("has-inspector", open);
    if (!open) {
      return; // keep the old content while the panel slides away
    }
    const parts = { host: inspectHost, sapper: inspectSapper, server: inspectServer, target: inspectTarget }[n.type](n);
    setHTML($("insp-head"), parts.head);
    setHTML($("insp-body"), parts.body);
  }

  function inspHead(ico, title, sub, extra) {
    return h`<div class="insp-title"><span class="card-icon">${icon(ico)}</span><div class="insp-names"><h2>${title}</h2><p>${sub}</p></div>
      <button type="button" class="icon-btn" data-act="inspector-close" data-fk="insp-close" aria-label="Close details" title="Close (Esc)">${icon("close")}</button></div>${extra || ""}`;
  }

  function presence(seen) {
    const online = isOnline(seen);
    return h`<span class="dot ${online ? "dot-emerald" : "dot-muted"}"></span>${online ? "Online" : "Offline"}, ${ago(seen)}`;
  }

  function inspectHost(n) {
    const tabs = [["ports", "Ports & Policy"], ["issues", "Issues"], ["inventory", "Inventory"], ["allowlist", "Allowlist"]].concat(n.k8s ? [["kubernetes", "Kubernetes"]] : []);
    // A machine can stop reporting its cluster while that tab is open.
    const tab = n.k8s || state.inspTab !== "kubernetes" ? state.inspTab : "ports";
    const head = inspHead(
      "server",
      n.name,
      h`${presence(n.seen)} <span class="mono">${n.agentId}</span>`,
      h`<div class="insp-quick">
        <button type="button" class="btn btn-sm" data-act="audit-open" data-agent="${n.agentId}" data-fk="quick-audit">${icon("radar")}Audit now</button>
        <button type="button" class="btn btn-sm" data-act="schedule-open" data-agent="${n.agentId}" data-fk="quick-schedule" ${state.unsupported.has("schedules") ? "disabled" : ""}>${icon("repeat")}Schedule</button>
        <button type="button" class="btn btn-sm" data-act="campaign-open" data-agent="${n.agentId}" data-fk="quick-campaign" ${state.unsupported.has("campaigns") ? "disabled" : ""}>${icon("target")}Run campaign</button>
      </div><div class="insp-tabs" role="tablist" aria-label="Machine details">${tabs.map(function (t) {
        const on = tab === t[0];
        return h`<button type="button" class="insp-tab ${on ? "is-active" : ""}" role="tab" id="insp-tab-${t[0]}" aria-selected="${String(on)}" aria-controls="insp-body" tabindex="${on ? "0" : "-1"}" data-act="insp-tab" data-tab="${t[0]}">${t[1]}${t[0] === "issues" && n.open.length ? h`<span class="count">${n.open.length}</span>` : ""}</button>`;
      })}</div>`
    );
    const body = { ports: hostPorts, issues: hostIssues, inventory: hostInventory, allowlist: hostAllowlist, kubernetes: hostKubernetes }[tab](n);
    return { head: head, body: body };
  }

  function auditButton(act, attrs, waiting, label, fk) {
    return h`<button type="button" class="btn btn-sm" data-act="${act}" ${attrs} data-fk="${fk}" ${waiting ? "disabled" : ""}>${waiting ? h`<span class="spinner"></span>Audit queued` : h`${icon("radar")}${label}`}</button>`;
  }

  function policyCell(n, p) {
    if (p.allowed) {
      return h`Allowed <button type="button" class="link" data-act="disallow" data-agent="${n.agentId}" data-port="${p.port}" data-fk="row-off-${p.key}" aria-label="Remove port ${p.port} from policy">Remove</button>`;
    }
    if (p.kind === "loopback" || p.proto === "udp") {
      return h`<span class="faint">Not needed</span>`;
    }
    if (p.kind === "exposure") {
      return h`<span class="tone-text-rose">Not allowed</span>`;
    }
    return h`Not allowed <button type="button" class="link" data-act="allow" data-agent="${n.agentId}" data-port="${p.port}" data-target="${(p.outside && p.outside.target) || ""}" data-fk="row-on-${p.key}" aria-label="Allow port ${p.port} in policy">Allow</button>`;
  }

  function hardeningHTML(n) {
    const x = n.inventory && n.inventory.hardening;
    if (!x) {
      return n.inventory ? h`<p class="hint">This agent does not report host hardening yet.</p>` : "";
    }
    const ssh = x.ssh_config || {};
    const root = lower(ssh.permit_root_login);
    const pass = lower(ssh.password_authentication);
    const sshOpen = n.ports.some(function (p) {
      return isSSH(n, p.port) && p.outside && p.outside.reachable;
    });
    const updates = Number(x.pending_security_updates) || 0;
    const suid = Number(x.unexpected_suid_count) || 0;
    const facts = [
      ["PermitRootLogin", !root ? "muted" : root === "no" ? "emerald" : root === "yes" ? "rose" : "amber", ssh.permit_root_login || "Not reported", root === "yes" ? "Root can sign in directly" : ""],
      ["PasswordAuthentication", !pass ? "muted" : pass === "no" ? "emerald" : sshOpen ? "rose" : "amber", ssh.password_authentication || "Not reported", pass === "yes" && sshOpen ? "SSH is reachable from outside" : ""],
      ["Firewall", x.firewall_active ? "emerald" : "rose", x.firewall_active ? "Active" + (x.firewall_backend_detected ? ", " + x.firewall_backend_detected : "") : "Not active", ""],
      ["Security updates", updates ? "amber" : "emerald", updates ? updates + " pending" : "None pending", ""],
    ].concat(suid ? [["Unexpected SUID files", "amber", String(suid), "Programs that run as root for any user"]] : []);
    const marks = { emerald: "check", amber: "drift", rose: "alert", muted: "minus" };
    return h`<section class="hardening" aria-labelledby="hardening-h"><h3 id="hardening-h">Hardening</h3><dl>${facts.map(function (f) {
      return h`<div ${f[3] ? h`title="${f[3]}"` : ""}><dt>${f[0]}</dt><dd class="tone-text-${f[1]}">${icon(marks[f[1]])}${f[2]}</dd></div>`;
    })}</dl></section>`;
  }

  function hostPorts(n) {
    const targets = hostTargets(n);
    const draft = state.policyDraft;
    const tools = h`<div class="insp-tools">
      <div class="insp-targets">${targets.length ? targets.map(function (t) {
        return h`<span class="mono tag">${t}</span>`;
      }) : h`<span class="faint">No external target mapped, so nothing is probed from outside.</span>`}</div>
      <div class="actions actions-sm">${auditButton("reaudit", h`data-agent="${n.agentId}"`, targets.some(auditQueued), "Re-audit", "reaudit")}
        <button type="button" class="btn btn-sm" data-act="policy-edit" data-agent="${n.agentId}" data-fk="policy-edit" aria-expanded="${String(Boolean(draft))}">${icon("edit")}Edit policy</button>
      </div></div>`;
    const editor = draft
      ? h`<form class="inline-form" novalidate>
        <label class="field" for="draft-targets"><span>External names or IPs</span><input id="draft-targets" class="input mono" data-draft="targets" value="${draft.targets}" placeholder="203.0.113.10, www.example.com" spellcheck="false" autocapitalize="off"/></label>
        <label class="field" for="draft-ports"><span>Ports allowed to be public</span><input id="draft-ports" class="input mono" data-draft="ports" value="${draft.ports}" placeholder="80, 443" spellcheck="false"/></label>
        ${draft.error ? h`<p class="form-error" role="alert">${draft.error}</p>` : ""}
        <div class="actions actions-sm"><button type="submit" class="btn btn-sm btn-primary" ${draft.saving ? "disabled" : ""}>Save policy</button><button type="button" class="btn btn-sm" data-act="policy-cancel">Cancel</button></div>
      </form>`
      : "";
    // Ports the policy allows but that were neither reported nor probed.
    const ghosts = ((n.policy && n.policy.intended_public_ports) || []).filter(function (p) {
      return !tcpPort(n, p);
    });
    const rows = n.ports.slice().sort(byUrgency).map(function (p) {
      const k = PORT_KINDS[p.kind];
      return h`<li class="port-row tone-${k.tone} ${state.focusPort === p.key ? "is-focus" : ""}">
        <div class="port-top"><span class="port-num mono">${icon(k.icon)}${p.port}${p.proto === "udp" ? "/udp" : ""}</span><span class="port-proc mono">${p.process}</span>${kindBadge(p)}</div>
        <dl class="port-facts"><div><dt>Inside</dt><dd>${insideText(p)}</dd></div><div><dt>Outside</dt><dd>${outsideText(p, n)}</dd></div><div><dt>Policy</dt><dd>${policyCell(n, p)}</dd></div></dl>
        ${p.kind === "exposure" ? h`<div class="actions actions-sm">${blockControl(n, p, "insp")}${allowControl(n, p, "insp")}</div>` : ""}
        ${p.drift ? h`<button type="button" class="link port-more" data-act="insp-tab" data-tab="issues">See open issues on this port</button>` : ""}
      </li>`;
    });
    return h`${tools}${editor}${hardeningHTML(n)}${rows.length ? h`<ul class="port-list">${rows}</ul>` : empty("server", "No ports to show", n.inventory ? "This machine reports nothing listening." : "Its first inventory has not arrived yet.")}
      ${ghosts.length ? h`<p class="hint">Policy also allows ${ghosts.join(", ")}, which nothing reported yet.</p>` : ""}`;
  }

  function hostIssues(n) {
    if (n.open.length) {
      return h`<div class="finding-list">${sortFindings(n.open).map(function (f) {
        return findingHTML(f, "issue");
      })}</div>`;
    }
    return n.reports.length
      ? empty("shieldcheck", "No open issues", "What sapper sees from outside matches this machine's policy.")
      : empty("radar", "Not checked from outside yet", "Map an external target, then run an audit.");
  }

  const INVENTORY = {
    sockets: {
      label: "Sockets",
      field: "listening_sockets",
      row: function (s) {
        return [s.port + "/" + s.protocol, s.local_address, s.process_name ? s.process_name + (s.pid ? " (" + s.pid + ")" : "") : ""];
      },
    },
    services: {
      label: "Services",
      field: "systemd_units",
      row: function (u) {
        return [u.name, "", u.active_state + (u.sub_state ? " (" + u.sub_state + ")" : "")];
      },
    },
    containers: {
      label: "Containers",
      field: "containers",
      row: function (c) {
        return [c.name, c.image, [c.runtime, c.state].filter(Boolean).join(", ")];
      },
    },
    packages: {
      label: "Packages",
      field: "packages",
      row: function (p) {
        return [p.name, p.version, p.architecture || ""];
      },
    },
  };

  function hostInventory(n) {
    const inv = n.inventory;
    if (!inv) {
      return empty("box", "No inventory yet", "This machine has checked in but has not sent its inventory.");
    }
    const cur = INVENTORY[state.invTab];
    const noun = cur.label.toLowerCase();
    const items = inv[cur.field] || [];
    const q = lower(state.invQuery);
    const rows = items.map(cur.row).filter(function (r) {
      return !q || lower(r.join(" ")).indexOf(q) !== -1;
    });
    const shown = rows.slice(0, 200);
    return h`<div class="inv-tools"><div class="seg seg-fill" role="group" aria-label="Inventory type">${Object.keys(INVENTORY).map(function (k) {
      return h`<button type="button" class="seg-btn" data-act="inv-tab" data-tab="${k}" data-fk="inv-${k}" aria-pressed="${String(k === state.invTab)}">${INVENTORY[k].label} <span class="seg-num">${(inv[INVENTORY[k].field] || []).length}</span></button>`;
    })}</div>
    <label class="search-field">${icon("search")}<input id="inv-query" type="search" value="${state.invQuery}" placeholder="Filter ${noun}" aria-label="Filter ${noun}"/></label></div>
    ${shown.length ? h`<ul class="inv-list">${shown.map(function (r) {
      return h`<li><span class="mono inv-main">${r[0]}</span><span class="mono inv-sub">${r[1]}</span><span class="inv-end">${r[2]}</span></li>`;
    })}</ul>` : items.length ? empty("search", "Nothing matches", "Try a shorter filter.") : empty("box", "None reported", "This machine reports no " + noun + ".")}
    ${rows.length > shown.length ? h`<p class="hint">Showing the first ${shown.length} of ${rows.length}. Filter to narrow it down.</p>` : ""}
    <p class="hint">${sourceTag("inside")} collected ${ago(inv.collected_at)}</p>`;
  }

  function hostAllowlist(n) {
    const c = n.caps;
    if (!c) {
      return empty("lock", "Allowlist not reported", "This agent has not sent its remediation settings. Update starfort to a version that does.");
    }
    const list = function (title, key, items) {
      return h`<section class="allow"><h3>${title}</h3><p class="mono allow-key">${key}</p>${items.length ? h`<div class="chips">${items.map(function (x) {
        return h`<span class="tag mono">${x}</span>`;
      })}</div>` : h`<p class="faint">None. Orders of this kind are refused.</p>`}</section>`;
    };
    return h`<div class="mode-line"><span class="mode-line-top">Agent mode ${c.readOnly ? badge("muted", "Read-only", "", "lock") : badge("violet", "Active remediation", "", "bolt")}</span><p>${c.readOnly ? "This machine reports, but refuses every order. Start starfort with -read-only=false to change that." : "This machine applies signed orders, and only for what is listed below."}</p></div>
      ${list("Firewall ports", "allowed_firewall_ports", c.ports)}${list("Services", "allowed_services", c.services)}${list("Packages", "allowed_packages", c.packages)}${n.k8s || c.namespaces.length ? list("Kubernetes namespaces", "allowed_k8s_namespaces", c.namespaces) : ""}
      <dl class="facts"><div><dt>Firewall backend</dt><dd class="mono">${c.firewall || "not reported"}</dd></div><div><dt>Package manager</dt><dd class="mono">${c.packager || "not reported"}</dd></div>${n.kernel ? h`<div><dt>Kernel</dt><dd class="mono">${n.kernel}</dd></div>` : ""}</dl>
      <p class="hint">The allowlist lives on the machine in its starfort config. It cannot be changed from here.</p>`;
  }

  /* Kubernetes tab: what runs in the cluster, riskiest first. */

  const MAX_PODS = 60;

  function podRisks(p) {
    return [
      p.privileged && ["rose", "Privileged", "Full control of the node"],
      p.host_pid && ["rose", "HostPID", "Sees and can signal every process on the node"],
      p.host_network && ["amber", "HostNetwork", "Uses the node's own network"],
      p.run_as_root && ["amber", "Root", "Runs as root inside the container"],
      !p.read_only_root_fs && ["muted", "RW root", "Can write to its own root filesystem"],
    ].filter(Boolean);
  }

  function riskWeight(p) {
    return (p.privileged ? 8 : 0) + (p.host_pid ? 4 : 0) + (p.host_network ? 2 : 0) + (p.run_as_root ? 1 : 0);
  }

  function phaseBadge(phase) {
    return phase ? badge({ Running: "emerald", Pending: "amber", Failed: "rose" }[phase] || "muted", phase) : "";
  }

  function podActions(n, p) {
    const button = function (action, ico, label, title) {
      return h`<button type="button" class="btn btn-sm" data-act="k8s-order" data-action="${action}" data-agent="${n.agentId}" data-ns="${p.namespace}" data-kind="${p.workload_kind}" data-name="${p.workload_name}" data-fk="pod-${action}-${p.namespace}-${p.name}" title="${title}">${icon(ico)}${label}</button>`;
    };
    const can = function (action) {
      return Boolean(p.workload_name) && K8S_KINDS[action].indexOf(p.workload_kind) !== -1;
    };
    if (!can(K8S_RESTART)) {
      return h`<p class="hint">No Deployment, StatefulSet or DaemonSet runs this pod, so orders cannot act on it.</p>`;
    }
    return h`<div class="actions actions-sm">${button(K8S_RESTART, "repeat", "Restart", "Fill in a rollout restart")}${can(K8S_SCALE) ? button(K8S_SCALE, "power", "Isolate (scale 0)", "Fill in an order that stops every pod of this workload") : ""}${button(K8S_NETPOL, "shield", "Deny ingress", "Fill in a NetworkPolicy that blocks incoming traffic")}</div>`;
  }

  function podHTML(n, p) {
    const owner = p.workload_name ? (p.workload_kind || "Workload") + " " + p.workload_name : "";
    return h`<li class="pod">
      <div class="pod-top"><b class="mono">${p.name}</b>${phaseBadge(p.phase)}</div>
      <p class="pod-meta"><span class="mono">${p.namespace}</span>${owner ? h`<span>${owner}</span>` : ""}${p.service_account ? h`<span title="Service account">${icon("shield")}${p.service_account}</span>` : ""}</p>
      ${p.image ? h`<p class="mono pod-image">${p.image}</p>` : ""}
      <div class="chips">${podRisks(p).map(function (r) {
        return badge(r[0], r[1], r[2]);
      })}</div>
      ${podActions(n, p)}
    </li>`;
  }

  function serviceHTML(s) {
    const type = (s.external_ips || []).length && s.type !== "NodePort" && s.type !== "LoadBalancer" ? "ExternalIPs" : s.type;
    const facts = [
      (s.ports || []).length ? "port " + s.ports.join(", ") : "",
      (s.node_ports || []).length ? "node port " + s.node_ports.join(", ") : "",
      (s.external_ips || []).join(", "),
    ].filter(Boolean);
    return h`<li class="k8s-row"><div><b class="mono">${s.name}</b><p class="pod-meta"><span class="mono">${s.namespace}</span>${facts.map(function (f) {
      return h`<span>${f}</span>`;
    })}</p></div>${badge("amber", type, "Can be reached from outside the cluster", "globe")}</li>`;
  }

  function ingressHTML(x) {
    return h`<li class="k8s-row"><div><b class="mono">${x.name}</b><p class="pod-meta"><span class="mono">${x.namespace}</span>${(x.hosts || []).length ? x.hosts.map(function (t) {
      return h`<span class="mono">${t}</span>`;
    }) : h`<span>Any host</span>`}</p></div>${x.has_tls ? badge("emerald", "TLS", (x.tls_hosts || []).join(", "), "lock") : badge("amber", "No TLS", "Served over plain HTTP", "unlock")}</li>`;
  }

  function hostKubernetes(n) {
    const k = n.k8s;
    const pods = k.pods || [];
    const q = lower(state.k8sQuery);
    const found = pods
      .filter(function (p) {
        const risks = podRisks(p).map(function (r) {
          return r[1];
        });
        return !q || lower([p.namespace, p.name, p.workload_kind, p.workload_name, p.image, p.phase].concat(risks).join(" ")).indexOf(q) !== -1;
      })
      .sort(function (a, b) {
        return riskWeight(b) - riskWeight(a) || a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name);
      });
    const shown = found.slice(0, MAX_PODS);
    const section = function (title, items, none) {
      return h`<section class="k8s-section"><h3>${title} <span class="seg-num">${items.length}</span></h3>${items.length ? h`<ul>${items}</ul>` : h`<p class="hint">${none}</p>`}</section>`;
    };
    return h`<dl class="facts"><div><dt>Cluster</dt><dd class="mono">${k.cluster_name}</dd></div><div><dt>Node</dt><dd class="mono">${k.node_name}</dd></div><div><dt>Kubernetes</dt><dd class="mono">${k.k8s_version || "not reported"}</dd></div></dl>
      <section class="k8s-section"><h3>Pods <span class="seg-num">${pods.length}</span></h3>
        ${pods.length ? h`<label class="search-field">${icon("search")}<input id="k8s-query" type="search" value="${state.k8sQuery}" placeholder="Filter by name, namespace or risk" aria-label="Filter pods"/></label>` : ""}
        ${shown.length ? h`<ul>${shown.map(function (p) {
          return podHTML(n, p);
        })}</ul>` : pods.length ? empty("search", "Nothing matches", "Try a shorter filter.") : h`<p class="hint">No pods reported on this node.</p>`}
        ${found.length > shown.length ? h`<p class="hint">Showing the first ${shown.length} of ${found.length}. Filter to narrow it down.</p>` : ""}
      </section>
      ${section("Exposed services", (k.services || []).map(serviceHTML), "No NodePort, LoadBalancer or external IP.")}
      ${section("Ingresses", (k.ingresses || []).map(ingressHTML), "No ingresses reported.")}
      <p class="hint">${sourceTag("inside")} collected ${ago(n.inventory.collected_at)}</p>`;
  }

  function inspectSapper(n) {
    const targets = n.reports.map(function (r) {
      return r.target_host;
    });
    state.data.policies.forEach(function (p) {
      (p.external_targets || []).forEach(function (t) {
        if (!includesTarget(targets, t)) {
          targets.push(t);
        }
      });
    });
    const rows = targets.map(function (t) {
      const r = n.reports.find(function (x) {
        return lower(x.target_host) === lower(t);
      });
      const results = (r && r.port_results) || [];
      const open = results.filter(function (p) {
        return p.reachable;
      }).length;
      return h`<li class="report"><div class="report-main"><b class="mono">${t}</b><p>${r ? h`${open} of ${plural(results.length, "port")} reachable, ${ago(r.audited_at)}` : "Not audited by this sapper yet"}</p>${!r ? "" : r.ownership_verified ? badge("emerald", "Ownership verified", "", "check") : badge("amber", "Ownership not verified", "", "drift")}</div>
        ${auditButton("audit-target", h`data-target="${t}"`, auditQueued(t), "Audit now", "audit-" + t)}</li>`;
    });
    return {
      head: inspHead("radar", n.agentId, presence(n.seen)),
      body: h`<div class="insp-tools"><span>${sourceTag("outside")}</span><div class="actions actions-sm"><button type="button" class="btn btn-sm btn-primary" data-act="audit-open" data-fk="sapper-new">${icon("plus")}New audit</button></div></div>
        ${rows.length ? h`<ul class="report-list">${rows}</ul>` : empty("radar", "No targets yet", "Queue an audit of a host or IP you own.")}
        ${state.model.sappers.length > 1 ? h`<p class="hint">Any online sapper can take a queued audit, not only this one.</p>` : ""}`,
    };
  }

  function inspectServer() {
    const m = state.model;
    const online = function (list) {
      return list.filter(function (n) {
        return isOnline(n.seen);
      }).length + " of " + list.length;
    };
    const facts = [
      ["Machines online", online(m.hosts)],
      ["Auditors online", online(m.sappers)],
      ["Open findings", m.open.length],
      ["Orders in flight", m.inFlight.length],
      ["Revoked certificates", state.data.revocations.length],
      ["Agent transport", "TLS 1.3 mTLS, opened by the agent"],
    ];
    return {
      head: inspHead("shieldcheck", "vauban-server", "Control plane"),
      body: h`<div class="mode-line">${state.canDispatch ? badge("violet", "Active control", "", "bolt") : badge("muted", "Offline signing", "", "lock")}<p>${modeCopy(state.canDispatch)}</p></div>
        <dl class="facts">${facts.map(function (f) {
          return h`<div><dt>${f[0]}</dt><dd>${f[1]}</dd></div>`;
        })}</dl>
        <div class="actions actions-sm"><button type="button" class="btn btn-sm" data-act="view" data-view="access">Manage access</button><button type="button" class="btn btn-sm" data-act="view" data-view="remediation">View orders</button></div>`,
    };
  }

  function inspectTarget(n) {
    return {
      head: inspHead("globe", n.name, h`Outside · unmapped, audited ${ago(n.report.audited_at)}`),
      body: h`<div class="insp-tools"><span>${sourceTag("outside")}</span><div class="actions actions-sm">${auditButton("audit-target", h`data-target="${n.name}"`, auditQueued(n.name), "Re-audit", "target-audit")}${mapButton(n.name, "target-map")}</div></div>
        <p class="hint">Until it is mapped, Vauban cannot tell which machine to fix or whether a port is meant to be open.</p>
        <ul class="port-list">${n.ports.map(function (p) {
          const k = PORT_KINDS[p.kind];
          return h`<li class="port-row tone-${k.tone} ${state.focusPort === p.key ? "is-focus" : ""}"><div class="port-top"><span class="port-num mono">${icon(k.icon)}${p.port}</span><span class="port-proc">${outsideText(p)}</span>${kindBadge(p)}</div></li>`;
        })}</ul>`,
    };
  }

  /* ---------------------------------------------------------------- *
   * Findings
   * ---------------------------------------------------------------- */

  function noFindings(filtered) {
    if (filtered) {
      return empty("search", "Nothing matches", "Try a shorter filter.");
    }
    if (state.findingFilter === "resolved") {
      return empty("clock", "Nothing resolved yet", "Fixed findings move here once sapper confirms them.");
    }
    if (state.data.reports.length) {
      return empty("shieldcheck", "No open findings", "What sapper sees from outside matches your policies.");
    }
    return empty("radar", "Nothing audited yet", "Run a perimeter audit to compare outside with inside.", newAuditButton());
  }

  function newAuditButton() {
    return h`<button type="button" class="btn btn-primary" data-act="audit-open">New audit</button>`;
  }

  function renderFindings() {
    pressed("finding-filter", "data-filter", state.findingFilter);
    const q = lower(state.findingQuery);
    const list = state.model.findings.filter(function (f) {
      if (state.findingFilter !== "all" && f.status !== state.findingFilter) {
        return false;
      }
      const host = state.model.hostByAgent.get(f.owner);
      return !q || lower([describeFinding(f).title, describeFinding(f).kind, f.target_host, f.port, f.owner, host && host.name, f.description].join(" ")).indexOf(q) !== -1;
    });
    const groups = new Map();
    sortFindings(list).forEach(function (f) {
      const key = f.owner || "~" + lower(f.target_host);
      groups.set(key, (groups.get(key) || []).concat(f));
    });
    setHTML(
      $("findings-body"),
      list.length
        ? Array.from(groups.values(), function (fs) {
            const f = fs[0];
            return h`<section class="group"><header class="group-head">${icon(f.owner ? "server" : "globe")}${f.owner ? hostLink(f.owner, f.hostname) : h`<span class="host-name mono">${f.target_host}</span>`}<span class="faint">${f.owner ? h`<span class="mono">${f.owner}</span>` : "Unmapped target"}</span><span class="push">${plural(fs.length, "finding")}</span></header><div class="finding-list">${fs.map(function (x) {
              return findingHTML(x, "list");
            })}</div></section>`;
          })
        : noFindings(q)
    );
  }

  /* ---------------------------------------------------------------- *
   * Endpoints
   * ---------------------------------------------------------------- */

  // Short column name, header name, report field, optional
  const HEADERS = [
    ["HSTS", "Strict-Transport-Security", "hsts"],
    ["CSP", "Content-Security-Policy", "csp"],
    ["Frame", "X-Frame-Options", "x_frame_options"],
    ["Sniff", "X-Content-Type-Options", "x_content_type_options"],
    ["Referrer", "Referrer-Policy", "referrer_policy", true],
  ];

  function headerCell(http, spec) {
    const name = spec[1];
    if (!http) {
      return h`<td data-label="${name}"><span class="faint">No HTTP</span></td>`;
    }
    const c = http[spec[2]] || {};
    const optional = Boolean(spec[3]);
    const tip = c.present ? name + ": " + (c.value || "(empty)") : name + " is not sent." + (optional ? " Recommended, not required." : "");
    const tone = c.present ? "emerald" : optional ? "muted" : "rose";
    return h`<td data-label="${name}"><span class="cell-mark tone-text-${tone}" tabindex="0" role="img" data-tip="${tip}" aria-label="${tip}">${icon(c.present ? "check" : optional ? "minus" : "close")}</span></td>`;
  }

  function tlsCell(t) {
    if (!t) {
      return h`<span class="faint">None</span>`;
    }
    const ok = t.protocol_version === "TLS 1.3" || t.protocol_version === "TLS 1.2";
    const tip = (t.cipher_suite || "Cipher not reported") + "\n" + (t.verified_chain ? "Certificate chain verified" : "Certificate chain not trusted");
    return h`<span class="tls" tabindex="0" data-tip="${tip}">${badge(ok ? "emerald" : "rose", t.protocol_version, "", ok ? "lock" : "unlock")}${t.verified_chain ? "" : badge("amber", "Untrusted")}</span>`;
  }

  function certCell(t) {
    if (!t) {
      return h`<span class="faint">No TLS</span>`;
    }
    const expires = timeOf(t.expires_at);
    const remaining = expires - Date.now();
    const days = Math.floor(remaining / DAY);
    const dead = t.expired || remaining <= 0;
    const start = timeOf(t.not_before);
    const span = start && expires > start ? expires - start : 90 * DAY;
    const left = dead ? 0 : Math.max(3, Math.min(100, (remaining / span) * 100));
    const tone = dead ? "rose" : remaining <= 14 * DAY ? "amber" : "emerald";
    const tip = ["Subject: " + t.subject, "Issuer: " + t.issuer, t.sans && t.sans.length ? "Names: " + t.sans.slice(0, 8).join(", ") : "", "Expires: " + new Date(expires).toLocaleString()].filter(Boolean).join("\n");
    return h`<span class="cert" tabindex="0" data-tip="${tip}"><span class="tone-text-${tone}">${dead ? "Expired" : days < 1 ? "Under a day left" : plural(days, "day") + " left"}</span><svg class="bar bar-${tone}" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect class="bar-bg" width="100" height="4"/><rect class="bar-fill" width="${left.toFixed(1)}" height="4"/></svg></span>`;
  }

  function byPort(list) {
    return new Map(
      (list || []).map(function (x) {
        return [Number(x.port), x];
      })
    );
  }

  const MATRIX_COLS = 4 + HEADERS.length;

  // Problems too specific for a column: they get a line of their own under the endpoint.
  function webIssues(x) {
    const out = [];
    if (x.cors_wildcard_credentials) {
      out.push(h`<li>${badge("rose", "CORS wildcard + credentials", "", "globe")}<span>Any site can read this endpoint as a signed-in visitor.</span></li>`);
    }
    if ((x.insecure_cookies || []).length) {
      out.push(h`<li>${badge("amber", "Insecure cookies", "", "cookie")}<span class="tags">${x.insecure_cookies.map(function (name) {
        return h`<span class="tag mono">${name}</span>`;
      })}</span></li>`);
    }
    (x.exposed_paths || []).forEach(function (e) {
      out.push(h`<li>${badge("rose", "Exposed path", "", "file")}<span class="mono endpoint">${e.path}</span><span class="tag mono">${e.status_code}</span>${e.evidence ? h`<span class="mono evidence">${e.evidence}</span>` : ""}</li>`);
    });
    return out;
  }

  function endpointRows(r) {
    const tls = byPort(r.tls_findings);
    const http = byPort(r.http_findings);
    const rows = sortNums(new Set([...tls.keys(), ...http.keys()])).map(function (port) {
      const x = http.get(port);
      const issues = x ? webIssues(x) : [];
      return h`<tr class="${issues.length ? "has-issues" : ""}">
          <td data-label="Endpoint"><span class="mono endpoint" title="${endpointText(r.target_host, port)}">:${port}</span></td>
          <td data-label="TLS">${tlsCell(tls.get(port))}</td>
          <td data-label="Certificate">${certCell(tls.get(port))}</td>
          ${HEADERS.map(function (spec) {
            return headerCell(x, spec);
          })}
          <td data-label="Server banner">${x && x.server_banner_exposed ? h`<span class="mono tone-text-amber">${x.server_banner}</span>` : h`<span class="faint">${x ? "Hidden" : "No HTTP"}</span>`}</td>
        </tr>${issues.length ? h`<tr class="row-wide row-issues"><td colspan="${MATRIX_COLS}"><ul class="issues">${issues}</ul></td></tr>` : ""}`;
    });
    (r.ssh_findings || []).forEach(function (x) {
      rows.push(h`<tr class="row-wide row-ssh"><td colspan="${MATRIX_COLS}"><span class="ssh-line"><span class="mono endpoint">:${x.port}</span>${badge("sky", "SSH" + (x.protocol_version ? " " + x.protocol_version : ""), "", "terminal")}<span class="mono evidence">${x.banner}</span></span></td></tr>`);
    });
    return rows;
  }

  function reachablePorts(r) {
    return (r.port_results || [])
      .filter(function (p) {
        return p.reachable;
      })
      .map(function (p) {
        return Number(p.port);
      });
  }

  // What changed since the scan before, counting only ports both scans probed.
  function scanChanges(cur, prev) {
    if (!prev) {
      return "";
    }
    const before = byPort(prev.port_results);
    const moves = (cur.port_results || []).filter(function (p) {
      const old = before.get(Number(p.port));
      return old && Boolean(old.reachable) !== Boolean(p.reachable);
    });
    return moves.length
      ? moves.map(function (p) {
          return p.reachable ? badge("rose", ":" + p.port + " opened") : badge("emerald", ":" + p.port + " closed");
        })
      : h`<span class="faint">No port changes</span>`;
  }

  function historyHTML(target) {
    const st = state.history.get(lower(target));
    if (!st) {
      return "";
    }
    let body;
    if (st.error) {
      body = h`<p class="form-error" role="alert">${st.error}</p>`;
    } else if (!st.reports) {
      body = h`<p class="hint loading"><span class="spinner"></span>Loading scan history</p>`;
    } else if (!st.reports.length) {
      body = h`<p class="hint">No earlier scans are stored for this target.</p>`;
    } else {
      body = h`<ol class="scans">${st.reports.map(function (r, i) {
        const open = sortNums(reachablePorts(r));
        const paths = (r.http_findings || []).reduce(function (n, x) {
          return n + (x.exposed_paths || []).length;
        }, 0);
        return h`<li class="scan"><span class="scan-when">${ago(r.audited_at)}</span><span class="scan-main"><span>${open.length} of ${plural((r.port_results || []).length, "port")} reachable${open.length ? h` <span class="mono faint">${open.slice(0, 12).join(", ")}${open.length > 12 ? ", …" : ""}</span>` : ""}</span>${paths ? h`<span class="tone-text-rose">${plural(paths, "exposed path")}</span>` : ""}</span><span class="scan-diff">${i < st.reports.length - 1 ? scanChanges(r, st.reports[i + 1]) : h`<span class="faint">Oldest shown</span>`}</span><span class="mono faint scan-by">${r.agent_id}</span></li>`;
      })}</ol>`;
    }
    return h`<tr class="row-wide row-history"><td colspan="${MATRIX_COLS}">${body}</td></tr>`;
  }

  async function loadHistory(target) {
    const key = lower(target);
    const st = state.history.get(key);
    if (!st || st.loading) {
      return;
    }
    st.loading = true;
    try {
      const res = await api(API + "/reports/history?target_host=" + encodeURIComponent(target) + "&limit=20");
      st.reports = Array.isArray(res.reports) ? res.reports : [];
      st.error = "";
    } catch (err) {
      if (err.status === 401) {
        handleWriteError(err);
        return;
      }
      st.error = err.status === 404 ? "This server does not keep scan history yet." : "Could not load the history: " + err.message;
    }
    st.loading = false;
    if (state.history.get(key) === st && state.view === "posture") {
      renderQuietly();
    }
  }

  function refreshHistory(target) {
    if (state.history.has(lower(target))) {
      loadHistory(target);
    }
  }

  function renderEndpoints() {
    const groups = state.data.reports
      .slice()
      .sort(function (a, b) {
        return a.target_host.localeCompare(b.target_host);
      })
      .map(function (r) {
        const target = r.target_host;
        const owner = state.model.owners.get(lower(target));
        const rows = endpointRows(r);
        const open = state.history.has(lower(target));
        return h`<tbody>
          <tr class="row-wide row-target"><td colspan="${MATRIX_COLS}"><div class="target-head">
            <span class="target-name"><b class="mono">${target}</b><span class="row-sub">${owner ? hostLink(owner) : h`<span>Unmapped</span>`}<span>audited ${ago(r.audited_at)}</span></span></span>
            <span class="actions actions-sm">
              <button type="button" class="btn btn-sm" data-act="history" data-target="${target}" data-fk="history-${target}" aria-expanded="${String(open)}">${icon("clock")}History</button>
              ${auditButton("audit-target", h`data-target="${target}"`, auditQueued(target), "Re-audit", "posture-audit-" + target)}
            </span>
          </div></td></tr>
          ${historyHTML(target)}
          ${rows.length ? rows : h`<tr class="row-wide"><td colspan="${MATRIX_COLS}"><span class="faint">No web or SSH service answered in the last audit.</span></td></tr>`}
        </tbody>`;
      });
    setHTML(
      $("posture-body"),
      groups.length
        ? h`<div class="table-wrap"><table class="table table-matrix"><thead><tr><th>Endpoint</th><th>TLS</th><th>Certificate</th>${HEADERS.map(function (spec) {
            return h`<th><abbr title="${spec[1]}">${spec[0]}</abbr></th>`;
          })}<th>Server banner</th></tr></thead>${groups}</table></div><p class="hint">Point at a mark, or tab to it, to read the exact value sapper received. Evidence is shown redacted.</p>`
        : empty("lock", "No endpoints seen yet", "Audit a target with TLS and header checks on to fill this in.", newAuditButton())
    );
  }

  /* ---------------------------------------------------------------- *
   * Scope picker: choose a machine starfort already reports, then its
   * ports as chips. Shared by audits, schedules, campaigns and policy.
   * The choice lives here, not in the page, so live updates can redraw
   * the chips at any time without losing it.
   * ---------------------------------------------------------------- */

  function newScope() {
    // picked: ports chosen from chips or presets. pinned: ports typed into "Extra port".
    return { agent: "", target: "", picked: new Set(), pinned: new Set(), preset: "all", auto: false, touched: false };
  }

  const scopes = { audit: newScope(), sch: newScope(), cmp: newScope(), policy: newScope() };

  function resetScopes() {
    Object.keys(scopes).forEach(function (k) {
      scopes[k] = newScope();
    });
  }

  // The same rule the server applies each time an auto-tracking schedule runs:
  // TCP sockets bound beyond loopback, plus what the policy allows.
  function trackedPorts(host) {
    if (!host) {
      return [];
    }
    const set = new Set(currentPolicy(host.agentId).ports);
    host.ports.forEach(function (p) {
      if (
        p.proto === "tcp" &&
        p.sockets.some(function (s) {
          return !isLoopback(s.local_address);
        })
      ) {
        set.add(p.port);
      }
    });
    return sortNums(set);
  }

  function findingPorts(host) {
    return sortNums(
      new Set(
        (host ? host.open : [])
          .map(function (f) {
            return f.port;
          })
          .filter(validPort)
      )
    );
  }

  // Ports where sapper got an answer of this kind: "tls_findings" or "http_findings".
  function answeringPorts(host, field) {
    const set = new Set();
    (host ? host.reports : []).forEach(function (r) {
      (r[field] || []).forEach(function (x) {
        set.add(Number(x.port));
      });
    });
    return set;
  }

  // Every port worth a chip: reported by starfort, open from outside, in policy or with an open finding.
  function portOptions(host, publicOnly) {
    if (!host) {
      return [];
    }
    const issues = new Set(findingPorts(host));
    const list = host.ports.filter(function (p) {
      if (p.proto !== "tcp") {
        return false;
      }
      const wanted = p.allowed || issues.has(p.port) || Boolean(p.outside && p.outside.reachable);
      return wanted || (p.sockets.length > 0 && !(publicOnly && p.kind === "loopback"));
    });
    const allowed = currentPolicy(host.agentId).ports;
    new Set(allowed.concat(Array.from(issues))).forEach(function (port) {
      if (!tcpPort(host, port)) {
        list.push({ key: String(port), port: port, proto: "tcp", sockets: [], outside: null, process: "", kind: "unprobed", allowed: allowed.indexOf(port) !== -1 });
      }
    });
    const local = function (p) {
      return p.kind === "loopback" ? 1 : 0;
    };
    return list.sort(function (a, b) {
      return local(a) - local(b) || comparePorts(a, b);
    });
  }

  function presetPorts(name, host) {
    const ports =
      name === "drift" ? findingPorts(host) : name === "web" ? sortNums(new Set([22, 80, 443, ...answeringPorts(host, "tls_findings"), ...answeringPorts(host, "http_findings")])) : trackedPorts(host);
    return ports.slice(0, MAX_PORTS);
  }

  function chosenPorts(p) {
    return sortNums(new Set([...p.picked, ...p.pinned]));
  }

  function defaultMachine() {
    const hosts = state.model.hosts;
    const mapped = hosts.find(function (n) {
      return hostTargets(n).length;
    });
    return mapped || hosts[0] ? (mapped || hosts[0]).agentId : "";
  }

  // Points a form at a machine ("" for a custom host) with everything it exposes selected.
  function pickMachine(prefix, agent, target) {
    const p = scopes[prefix];
    const host = state.model.hostByAgent.get(agent);
    p.agent = agent;
    p.target = agent ? target || (host && hostTargets(host)[0]) || "" : "";
    p.preset = "all";
    p.picked = new Set(presetPorts("all", host));
    p.pinned = new Set();
    p.auto = prefix === "sch" && Boolean(agent);
    $(prefix + "-extra").value = "";
    if ($(prefix + "-target")) {
      $(prefix + "-target").value = agent ? "" : target || "";
    }
  }

  function machineOptions(selected) {
    const hosts = state.model.hosts;
    const names = hosts.map(function (n) {
      return n.name;
    });
    const gone = selected && !state.model.hostByAgent.has(selected);
    return h`${hosts.map(function (n) {
      const targets = hostTargets(n);
      const twin = names.indexOf(n.name) !== names.lastIndexOf(n.name);
      const where = !targets.length ? "no target mapped" : targets.length > 2 ? targets[0] + " +" + (targets.length - 1) + " more" : targets.join(", ");
      return h`<option value="${n.agentId}">${n.name}${twin ? " (" + n.agentId + ")" : ""} · ${where}</option>`;
    })}${gone ? h`<option value="${selected}">${selected} · no longer reporting</option>` : ""}<option value="">Custom host / IP…</option>`;
  }

  // Where the probe goes: the machine's one mapped target, or a choice when it has several.
  function reachHTML(prefix, p, targets) {
    return h`<span id="${prefix}-reach-h">Target</span>${
      targets.length === 1
        ? h`<div class="reach mono">${icon("globe")}${targets[0]}</div>`
        : h`<div class="chips" role="radiogroup" aria-labelledby="${prefix}-reach-h">${targets.map(function (t) {
            const on = lower(t) === lower(p.target);
            return h`<button type="button" class="chip chip-pick ${on ? "is-on" : ""}" role="radio" aria-checked="${String(on)}" tabindex="${on ? "0" : "-1"}" data-act="scope-target" data-scope="${prefix}" data-target="${t}" data-fk="reach-${t}">${t}</button>`;
          })}</div>`
    }`;
  }

  function portFace(o, tls) {
    const k = PORT_KINDS[o.kind];
    const secure = tls.has(o.port);
    const tip = [k.label, o.allowed && o.kind !== "public" ? "allowed in policy" : "", o.process, secure ? "TLS" : ""].filter(Boolean).join(", ");
    return {
      tone: k.tone,
      tip: tip,
      body: h`${icon(k.icon)}<span>:${o.port}</span>${o.process ? h`<span class="pick-proc">${o.process}</span>` : ""}${secure ? h`<span class="pick-flag">TLS</span>` : ""}${o.kind === "loopback" ? h`<span class="pick-flag">local</span>` : ""}`,
    };
  }

  function pinnedChip(prefix, port, option, tls) {
    const f = option ? portFace(option, tls) : { tone: "muted", tip: "Not reported by starfort", body: h`${icon("plus")}<span>:${port}</span>` };
    return h`<span class="chip pick is-on is-pinned tone-${f.tone}" title="${f.tip}">${f.body}<button type="button" data-act="port-unpin" data-scope="${prefix}" data-port="${port}" data-fk="unpin-${port}" aria-label="Remove extra port ${port}">${icon("close")}</button></span>`;
  }

  function presetsHTML(prefix, p, host) {
    const same = function (name) {
      const ports = presetPorts(name, host);
      return (
        ports.length > 0 &&
        ports.length === p.picked.size &&
        ports.every(function (x) {
          return p.picked.has(x);
        })
      );
    };
    const names = ["all", "drift", "web"];
    const on = same(p.preset) ? p.preset : names.find(same);
    const labels = { all: "All exposed", drift: "Drift only", web: "Web + SSH" };
    return h`<div class="seg" role="group" aria-label="Port presets">${names.map(function (name) {
      const n = presetPorts(name, host).length;
      const why = n ? "" : name === "drift" ? "No open findings on this machine" : "No ports reported yet";
      return h`<button type="button" class="seg-btn" data-act="port-preset" data-scope="${prefix}" data-preset="${name}" data-fk="preset-${name}" aria-pressed="${String(name === on)}" ${why ? h`disabled title="${why}"` : ""}>${labels[name]} <span class="seg-num">${n}</span></button>`;
    })}</div>`;
  }

  function pickerNote(prefix, p, host, total) {
    if (prefix !== "policy" && total > MAX_PORTS) {
      return p.auto ? "One audit probes up to " + MAX_PORTS + " ports, so the highest-numbered ones are left out." : "One audit probes up to " + MAX_PORTS + " ports. Turn some off.";
    }
    if (p.auto) {
      return total ? "" : "No ports reported yet. Until they are, 22, 80 and 443 are probed.";
    }
    if (prefix === "cmp" && !total) {
      return "None selected, so the playbook picks its own ports.";
    }
    return portOptions(host).length ? "" : "This machine has not reported any ports yet. Add the ones you need.";
  }

  function renderPorts(prefix, p, host) {
    const options = portOptions(host, prefix === "policy");
    const tls = answeringPorts(host, "tls_findings");
    const byNumber = new Map(
      options.map(function (o) {
        return [o.port, o];
      })
    );
    const tracked = trackedPorts(host);
    const chosen = chosenPorts(p);
    let chips;
    let total;
    if (p.auto) {
      total = new Set([...tracked, ...p.pinned]).size;
      chips = h`${tracked
        .filter(function (port) {
          return !p.pinned.has(port);
        })
        .map(function (port) {
          const f = portFace(byNumber.get(port), tls);
          return h`<span class="chip pick is-tracked tone-${f.tone}" title="${f.tip}">${f.body}</span>`;
        })}${sortNums(p.pinned).map(function (port) {
        return pinnedChip(prefix, port, byNumber.get(port), tls);
      })}`;
    } else {
      total = chosen.length;
      chips = h`${options.map(function (o) {
        const f = portFace(o, tls);
        const on = p.picked.has(o.port) || p.pinned.has(o.port);
        return h`<button type="button" class="chip pick ${on ? "is-on" : ""} tone-${f.tone}" data-act="port-pick" data-scope="${prefix}" data-port="${o.port}" data-fk="pick-${o.port}" aria-pressed="${String(on)}" title="${f.tip}" aria-label="Port ${o.port}, ${f.tip}">${f.body}</button>`;
      })}${chosen
        .filter(function (port) {
          return !byNumber.has(port);
        })
        .map(function (port) {
          return pinnedChip(prefix, port, null, tls);
        })}`;
    }
    setHTML($(prefix + "-chips"), chips);
    $(prefix + "-chips").classList.toggle("is-long", $(prefix + "-chips").childElementCount > 30);
    if ($(prefix + "-presets")) {
      $(prefix + "-presets").hidden = p.auto;
      setHTML($(prefix + "-presets"), presetsHTML(prefix, p, host));
    }
    setText($(prefix + "-picker-n"), p.auto ? plural(tracked.length, "port") + (p.pinned.size ? ", " + p.pinned.size + " pinned" : "") : total + (prefix === "policy" ? " allowed" : " selected"));
    const note = pickerNote(prefix, p, host, total);
    setText($(prefix + "-picker-note"), note);
    $(prefix + "-picker-note").hidden = !note;
  }

  function renderScope(prefix) {
    const p = scopes[prefix];
    const host = state.model.hostByAgent.get(p.agent);
    if (prefix === "policy") {
      $("policy-picker").hidden = false;
      renderPorts(prefix, p, host);
      return;
    }
    const sel = $(prefix + "-machine");
    setHTML(sel, machineOptions(p.agent));
    if (sel.value !== p.agent) {
      sel.value = p.agent;
    }
    const managed = Boolean(p.agent);
    const targets = host ? hostTargets(host) : [];
    // A target mapped while the form is open fills in, unless one is being typed.
    if (managed && !p.target && targets.length && !$(prefix + "-target").value.trim()) {
      p.target = targets[0];
    }
    if (managed && p.target && !includesTarget(targets, p.target)) {
      targets.push(p.target);
    }
    const known = managed && Boolean(p.target);
    $(prefix + "-reach").hidden = !known;
    if (known) {
      setHTML($(prefix + "-reach"), reachHTML(prefix, p, targets));
    }
    $(prefix + "-target-field").hidden = known;
    $(prefix + "-ports-field").hidden = managed;
    $(prefix + "-picker").hidden = !managed;
    if (prefix === "sch") {
      $("sch-auto-row").hidden = !managed;
      setAttr($("sch-auto"), "aria-checked", p.auto);
      const n = trackedPorts(host).length;
      const name = host ? host.name : p.agent;
      setText($("sch-auto-hint"), p.auto ? "Follows " + name + " · " + plural(n, "port") + " tracked now — newly opened ports are probed automatically." : "Off. Only the ports you select below are probed.");
      setText($("sch-picker-h"), p.auto ? "Tracked now" : "Ports");
      setAttr($("sch-extra"), "placeholder", p.auto ? "Extra pinned port" : "Extra port");
      setAttr($("sch-extra"), "aria-label", p.auto ? "Extra pinned port" : "Extra port");
      $("sch-extra").classList.toggle("is-wide", p.auto);
    }
    if (managed) {
      renderPorts(prefix, p, host);
    }
  }

  // Fresh data redraws the chips in an open sheet. The campaign form redraws with its view.
  function renderOpenSheets() {
    ["audit", "sch", "policy"].forEach(function (prefix) {
      if ($(prefix + "-picker").closest("dialog").open) {
        renderScope(prefix);
      }
    });
  }

  // Moves what was typed into "Extra port" into the selection. Throws when it is not a port.
  function takeExtra(prefix) {
    const input = $(prefix + "-extra");
    const ports = parsePorts(input.value);
    const p = scopes[prefix];
    const known = portOptions(state.model.hostByAgent.get(p.agent), prefix === "policy").map(function (o) {
      return o.port;
    });
    ports.forEach(function (port) {
      (p.auto || known.indexOf(port) === -1 ? p.pinned : p.picked).add(port);
    });
    input.value = "";
    if (ports.length) {
      p.touched = true;
      renderScope(prefix);
    }
  }

  function addExtra(prefix) {
    const form = $(prefix + "-extra").closest("form");
    try {
      takeExtra(prefix);
      formError(form, "");
    } catch (err) {
      formError(form, err.message);
    }
    $(prefix + "-extra").focus();
  }

  // What a form will send. Ports may stay empty for a playbook or an auto-tracked machine.
  function readScope(prefix, portsOptional) {
    const p = scopes[prefix];
    if (p.agent) {
      takeExtra(prefix);
    }
    const targets = p.agent && p.target ? [p.target] : parseTargets($(prefix + "-target").value);
    if (targets.length !== 1) {
      throw new Error("Enter one hostname or IP address.");
    }
    const ports = !p.agent ? parsePorts($(prefix + "-ports").value) : p.auto ? sortNums(p.pinned) : chosenPorts(p);
    if (ports.length > MAX_PORTS) {
      throw new Error("One audit probes up to " + MAX_PORTS + " ports. " + (p.agent ? "Turn some off." : "Split this into several."));
    }
    if (!ports.length && !portsOptional && !p.auto) {
      throw new Error(p.agent ? "Select at least one port." : "Enter at least one port.");
    }
    return { agent: p.agent, target: targets[0], ports: ports, auto: p.auto };
  }

  function touchScope(el, work) {
    const prefix = attr(el, "scope");
    const p = scopes[prefix];
    p.touched = true;
    work(p, state.model.hostByAgent.get(p.agent));
    if (prefix === "cmp") {
      renderLauncher(); // the suggested name follows the target
    } else {
      renderScope(prefix);
    }
  }

  /* ---------------------------------------------------------------- *
   * Campaigns
   * ---------------------------------------------------------------- */

  const PLAYBOOKS = {
    perimeter_exposure_drill: "Perimeter Exposure Drill",
    tls_http_hardening: "TLS & HTTP Hardening",
    ssh_bastion_audit: "SSH Bastion Audit",
    full_purple_baseline: "Full Purple Baseline",
  };

  function isRunning(c) {
    return c.status === "running";
  }

  function scoreTone(n) {
    return n >= 80 ? "emerald" : n >= 50 ? "amber" : "rose";
  }

  function scoreRing(c) {
    if (isRunning(c)) {
      return h`<span class="score is-running"><svg viewBox="0 0 48 48" aria-hidden="true"><circle class="score-track" cx="24" cy="24" r="21"/><circle class="score-arc" cx="24" cy="24" r="21" pathLength="100" stroke-dasharray="26 100"/></svg><span class="sr-only">Running, no score yet</span></span>`;
    }
    const n = Math.max(0, Math.min(100, Math.round(Number(c.score) || 0)));
    return h`<span class="score tone-${scoreTone(n)}"><svg viewBox="0 0 48 48" aria-hidden="true"><circle class="score-track" cx="24" cy="24" r="21"/>${n ? h`<circle class="score-arc" cx="24" cy="24" r="21" pathLength="100" stroke-dasharray="${n} 100"/>` : ""}</svg><b>${n}</b><span class="sr-only"> out of 100</span></span>`;
  }

  function teamChecks(c, team) {
    return (c.checks || []).filter(function (x) {
      return x.team === team;
    });
  }

  function tally(checks) {
    return (
      checks.filter(function (x) {
        return x.passed;
      }).length +
      " of " +
      checks.length
    );
  }

  function severityTone(sev) {
    return { CRITICAL: "rose", HIGH: "rose", MEDIUM: "amber" }[String(sev || "").toUpperCase()] || "muted";
  }

  function teamHTML(c, team, title, ico) {
    const checks = teamChecks(c, team).sort(function (a, b) {
      return Number(a.passed) - Number(b.passed);
    });
    return h`<section class="team team-${team}"><h3>${icon(ico)}${title}<span class="push">${checks.length ? tally(checks) + " passed" : ""}</span></h3>${checks.length
      ? h`<ul>${checks.map(function (x) {
          return h`<li class="check-row"><div class="check-top"><span>${x.name}</span>${!x.passed && x.severity ? badge(severityTone(x.severity), String(x.severity).charAt(0).toUpperCase() + String(x.severity).slice(1).toLowerCase()) : ""}${x.passed ? badge("emerald", "Passed", "", "check") : badge("rose", "Failed", "", "close")}</div>${x.detail ? h`<p>${x.detail}</p>` : ""}</li>`;
        })}</ul>`
      : h`<p class="hint">${isRunning(c) ? "Waiting for results." : "This playbook ran no checks on this side."}</p>`}</section>`;
  }

  function durationText(ms) {
    const sec = Math.max(1, Math.round(ms / 1000));
    return sec < 90 ? sec + "s" : sec < 5400 ? Math.round(sec / 60) + " min" : Math.round(sec / 3600) + " h";
  }

  function campaignHTML(c) {
    const id = c.campaign_id;
    const open = state.openCampaigns.has(id);
    const running = isRunning(c);
    const status = running ? h`<span class="badge tone-violet"><span class="spinner"></span>Running</span>` : c.status === "failed" ? badge("rose", "Did not finish", "", "alert") : badge("emerald", "Completed", "", "check");
    const red = teamChecks(c, "red");
    const blue = teamChecks(c, "blue");
    const took = !running && timeOf(c.completed_at) && timeOf(c.started_at) ? timeOf(c.completed_at) - timeOf(c.started_at) : 0;
    const exportButton = function (format, label) {
      return h`<button type="button" class="btn btn-sm" data-act="campaign-export" data-id="${id}" data-format="${format}" data-fk="export-${format}-${id}" ${running || state.busy.has("export:" + id + format) ? "disabled" : ""} title="${running ? "Ready when the exercise finishes" : ""}">${icon("download")}${label}</button>`;
    };
    return h`<article class="panel campaign">
      <div class="campaign-row">
        ${scoreRing(c)}
        <div class="campaign-main">
          <div class="campaign-top"><h3>${c.name || PLAYBOOKS[c.template] || "Exercise"}</h3>${status}</div>
          <p class="campaign-meta"><span>${PLAYBOOKS[c.template] || c.template}</span><span class="mono">${c.target_host}</span>${c.agent_id ? hostLink(c.agent_id) : ""}${(c.ports || []).length ? h`<span title="${c.ports.join(", ")}">${plural(c.ports.length, "port")}</span>` : ""}<span>${ago(c.started_at)}${took ? ", took " + durationText(took) : ""}</span></p>
          ${red.length || blue.length ? h`<p class="tallies">${red.length ? h`<span class="tally tally-red">${icon("radar")}Red ${tally(red)}</span>` : ""}${blue.length ? h`<span class="tally tally-blue">${icon("server")}Blue ${tally(blue)}</span>` : ""}</p>` : ""}
        </div>
        <div class="actions actions-sm">
          <button type="button" class="btn btn-sm" data-act="campaign-toggle" data-id="${id}" data-fk="checks-${id}" aria-expanded="${String(open)}" aria-controls="checks-${id}">${open ? "Hide checks" : "Show checks"}</button>
          ${exportButton("markdown", "Export Markdown")}${exportButton("json", "Export JSON")}
        </div>
      </div>
      ${open ? h`<div id="checks-${id}" class="teams">${teamHTML(c, "red", "Red team · sapper", "radar")}${teamHTML(c, "blue", "Blue team · starfort", "server")}</div>` : ""}
    </article>`;
  }

  function unsupported(what) {
    return empty("drift", "Not available on this server", "Update vauban-server to use " + what + ".");
  }

  function renderLauncher() {
    fillTargetList();
    // Until someone chooses, follow the fleet: machines arrive after the first render.
    const typed = ["target", "ports", "extra"].some(function (f) {
      return $("cmp-" + f).value.trim();
    });
    if (!scopes.cmp.touched && !typed) {
      pickMachine("cmp", defaultMachine());
    }
    renderScope("cmp");
    const target = scopes.cmp.target || $("cmp-target").value.trim();
    document.querySelectorAll(".playbook").forEach(function (c) {
      const on = c.getAttribute("data-template") === state.playbook;
      c.setAttribute("aria-checked", String(on));
      c.tabIndex = on ? 0 : -1;
    });
    setAttr($("cmp-name"), "placeholder", PLAYBOOKS[state.playbook] + (target ? " on " + target : ""));
    const off = state.unsupported.has("campaigns");
    $("cmp-launch").disabled = off || state.busy.has("campaign");
    const online = state.model.sappers.some(function (n) {
      return isOnline(n.seen);
    });
    setText($("cmp-note"), !off && state.loaded && !online ? "No auditor is online. The exercise starts when a sapper checks in." : "");
  }

  function renderCampaigns() {
    renderLauncher();
    const list = state.data.campaigns.slice().sort(function (a, b) {
      return Number(isRunning(b)) - Number(isRunning(a)) || timeOf(b.started_at) - timeOf(a.started_at);
    });
    setHTML(
      $("campaigns-body"),
      state.unsupported.has("campaigns")
        ? unsupported("campaigns")
        : list.length
          ? h`<div class="campaigns">${list.slice(0, 50).map(campaignHTML)}</div>${list.length > 50 ? h`<p class="hint">Showing the latest 50 of ${list.length}.</p>` : ""}`
          : empty("target", "No exercises yet", "Pick a playbook and a target you own. You get a score and a list of what held and what did not.")
    );
  }

  async function submitCampaign() {
    const t = readScope("cmp", true);
    const body = { name: $("cmp-name").value.trim() || PLAYBOOKS[state.playbook] + " on " + t.target, template: state.playbook, target_host: t.target };
    if (t.agent) {
      body.agent_id = t.agent;
    }
    if (t.ports.length) {
      body.ports = t.ports;
    }
    const res = await api(API + "/campaigns", { method: "POST", body: body });
    if (res.campaign_id) {
      state.openCampaigns.add(res.campaign_id);
    }
    $("cmp-name").value = ""; // the machine stays, ready for the next playbook
    toast(body.name + " launched");
    await sync({ fresh: true });
  }

  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 30000);
  }

  // The report needs the Authorization header, so a plain link cannot fetch it.
  async function exportCampaign(id, format) {
    const key = "export:" + id + format;
    if (state.busy.has(key)) {
      return;
    }
    state.busy.add(key);
    render();
    try {
      const resp = await fetch(API + "/campaigns/" + encodeURIComponent(id) + "/report?format=" + format, {
        headers: { Authorization: "Bearer " + state.token },
        cache: "no-store",
      });
      if (!resp.ok) {
        const err = new Error("Could not export the report (" + resp.status + ")");
        err.status = resp.status;
        throw err;
      }
      saveBlob(await resp.blob(), "vauban-" + id.replace(/[^a-zA-Z0-9._-]/g, "_") + (format === "json" ? ".json" : ".md"));
    } catch (err) {
      handleWriteError(err);
    } finally {
      state.busy.delete(key);
      render();
    }
  }

  /* ---------------------------------------------------------------- *
   * Automation
   * ---------------------------------------------------------------- */

  const INTERVALS = [60, 300, 900, 1800, 3600, 21600, 43200, 86400];

  function intervalText(sec) {
    const s = Number(sec) || 0;
    if (s === 86400) return "Every day";
    if (s === 3600) return "Every hour";
    if (s === 60) return "Every minute";
    if (s % 3600 === 0) return "Every " + s / 3600 + " hours";
    if (s % 60 === 0) return "Every " + s / 60 + " min";
    return "Every " + s + " s";
  }

  const HOOK_EVENTS = {
    finding_opened: "Finding opens",
    finding_resolved: "Finding resolved",
    remediation_completed: "Order finishes",
    campaign_completed: "Campaign finishes",
  };

  function scheduleHTML(x) {
    const id = x.schedule_id;
    const ports = x.ports || [];
    const busy = state.busy.has("schedule:" + id);
    const host = x.sync_from_inventory ? state.model.hostByAgent.get(x.agent_id) : null;
    const tracked = trackedPorts(host);
    return h`<li class="rule ${x.enabled ? "" : "is-paused"}">
      <button type="button" class="switch" role="switch" aria-checked="${String(Boolean(x.enabled))}" aria-label="Audit ${x.target_host} on a timer" data-act="schedule-toggle" data-id="${id}" data-fk="sw-${id}" ${busy ? "disabled" : ""}><span></span></button>
      <div class="rule-main">
        <div class="rule-top"><b class="mono">${x.target_host}</b><span>${intervalText(x.interval_seconds)}</span>${x.sync_from_inventory ? badge("violet", "Auto-sync · " + (host ? host.name : x.agent_id), "Newly opened ports on this machine are probed automatically", "repeat") : ""}</div>
        <div class="chips">${checkNames(x).map(function (c) {
          return badge("violet", c);
        })}${x.sync_from_inventory ? h`<span class="tag" title="${tracked.join(", ")}">${plural(tracked.length, "port")} tracked</span>` : ""}${ports.slice(0, 12).map(function (p) {
          return h`<span class="tag mono" ${x.sync_from_inventory ? h`title="Pinned: probed even when the machine does not report it"` : ""}>${x.sync_from_inventory ? "+ " + p + " pinned" : p}</span>`;
        })}${ports.length > 12 ? h`<span class="tag" title="${ports.join(", ")}">+${ports.length - 12} more</span>` : ""}</div>
      </div>
      <dl class="rule-times"><div><dt>Next run</dt><dd>${x.enabled ? until(x.next_run_at) : "Paused"}</dd></div><div><dt>Last run</dt><dd>${ago(x.last_run_at)}</dd></div></dl>
      <div class="actions actions-sm">
        <button type="button" class="btn btn-sm" data-act="schedule-edit" data-id="${id}" data-fk="edit-${id}">${icon("edit")}Edit</button>
        <button type="button" class="icon-btn" data-act="schedule-delete" data-id="${id}" data-fk="del-${id}" aria-label="Delete the schedule for ${x.target_host}" title="Delete">${icon("trash")}</button>
      </div>
    </li>`;
  }

  function hookTone(status) {
    return /\b2\d\d\b|\bok\b|success|delivered/i.test(status) && !/fail|error/i.test(status) ? "emerald" : "rose";
  }

  function webhookHTML(x) {
    const id = x.webhook_id;
    const busy = state.busy.has("webhook:" + id);
    return h`<li class="rule ${x.enabled ? "" : "is-paused"}">
      <span class="order-icon tone-violet">${icon("bell")}</span>
      <div class="rule-main">
        <div class="rule-top"><b>${x.name}</b>${x.has_secret ? badge("emerald", "HMAC signed", "Each delivery carries a signature made with your secret", "lock") : badge("muted", "Not signed")}${x.enabled ? "" : badge("muted", "Paused")}</div>
        <p class="mono rule-url">${x.url}</p>
        <div class="chips">${(x.events || []).map(function (e) {
          return h`<span class="tag">${HOOK_EVENTS[e] || e}</span>`;
        })}</div>
      </div>
      <dl class="rule-times"><div><dt>Last delivery</dt><dd>${timeOf(x.last_sent_at) ? ago(x.last_sent_at) : "None yet"}</dd></div>${x.last_status ? h`<div><dt>Result</dt><dd class="tone-text-${hookTone(x.last_status)}">${x.last_status}</dd></div>` : ""}</dl>
      <div class="actions actions-sm">
        <button type="button" class="btn btn-sm" data-act="webhook-test" data-id="${id}" data-fk="test-${id}" ${busy ? "disabled" : ""}>${busy ? h`<span class="spinner"></span>` : icon("send")}Test</button>
        <button type="button" class="icon-btn" data-act="webhook-delete" data-id="${id}" data-fk="delh-${id}" aria-label="Delete ${x.name}" title="Delete">${icon("trash")}</button>
      </div>
    </li>`;
  }

  function byCreated(a, b) {
    return timeOf(a.created_at) - timeOf(b.created_at);
  }

  function renderAutomation() {
    const d = state.data;
    $("schedule-new").disabled = state.unsupported.has("schedules");
    $("webhook-new").disabled = state.unsupported.has("webhooks");
    setHTML(
      $("schedules-body"),
      state.unsupported.has("schedules")
        ? unsupported("recurring audits")
        : d.schedules.length
          ? h`<ul class="rule-list">${d.schedules.slice().sort(byCreated).map(scheduleHTML)}</ul>`
          : empty("repeat", "No recurring audits", "Add one and Vauban spots a port that opens, or a certificate about to expire, without you asking.")
    );
    setHTML(
      $("webhooks-body"),
      state.unsupported.has("webhooks")
        ? unsupported("alert webhooks")
        : d.webhooks.length
          ? h`<ul class="rule-list">${d.webhooks.slice().sort(byCreated).map(webhookHTML)}</ul>`
          : empty("bell", "No webhooks", "Send findings and results to a chat channel, a ticket queue or your own service.")
    );
  }

  function findSchedule(id) {
    return state.data.schedules.find(function (x) {
      return x.schedule_id === id;
    });
  }

  function findWebhook(id) {
    return state.data.webhooks.find(function (x) {
      return x.webhook_id === id;
    });
  }

  function scheduleBody(x) {
    return {
      agent_id: x.agent_id || "",
      sync_from_inventory: Boolean(x.sync_from_inventory),
      target_host: x.target_host,
      ports: x.ports || [],
      interval_seconds: x.interval_seconds,
      check_tls: Boolean(x.check_tls),
      check_http_headers: Boolean(x.check_http_headers),
      check_http_paths: Boolean(x.check_http_paths),
      check_ssh: Boolean(x.check_ssh),
      enabled: Boolean(x.enabled),
    };
  }

  // One write at a time per item, then a refresh. The work returns what to tell the operator.
  async function change(key, work) {
    if (state.busy.has(key)) {
      return;
    }
    state.busy.add(key);
    render();
    try {
      const message = await work();
      await sync({ fresh: true });
      if (message) {
        toast(message);
      }
    } catch (err) {
      handleWriteError(err);
    } finally {
      state.busy.delete(key);
      render();
    }
  }

  function askDelete(title, text, run, verb) {
    state.pendingConfirm = run;
    setText($("confirm-go"), verb || "Delete");
    setText($("confirm-h"), title);
    setText($("confirm-desc"), text);
    $("confirm-modal").showModal();
  }

  function setChecks(prefix, x) {
    $(prefix + "-tls").checked = Boolean(x.check_tls);
    $(prefix + "-http").checked = Boolean(x.check_http_headers);
    $(prefix + "-paths").checked = Boolean(x.check_http_paths);
    $(prefix + "-ssh").checked = Boolean(x.check_ssh);
  }

  function readChecks(prefix) {
    return {
      check_tls: $(prefix + "-tls").checked,
      check_http_headers: $(prefix + "-http").checked,
      check_http_paths: $(prefix + "-paths").checked,
      check_ssh: $(prefix + "-ssh").checked,
    };
  }

  // Loads a saved schedule. One made before machines could be linked finds its machine by target.
  function loadScheduleScope(x) {
    const p = scopes.sch;
    pickMachine("sch", x.agent_id || state.model.owners.get(lower(x.target_host)) || "", x.target_host);
    p.touched = true;
    if (!p.agent) {
      $("sch-ports").value = (x.ports || []).join(", ");
      return;
    }
    p.auto = Boolean(x.sync_from_inventory);
    const saved = (x.ports || []).map(Number);
    if (p.auto) {
      p.pinned = new Set(saved);
      return;
    }
    // Ports starfort does not report stay pinned, so switching auto-tracking on keeps them.
    const known = portOptions(state.model.hostByAgent.get(p.agent)).map(function (o) {
      return o.port;
    });
    p.picked = new Set();
    saved.forEach(function (port) {
      (known.indexOf(port) === -1 ? p.pinned : p.picked).add(port);
    });
  }

  // x: the schedule to edit, or null for a new one on this machine.
  function openScheduleSheet(x, agent) {
    const cur = x || { target_host: "", ports: [], interval_seconds: 3600, check_tls: true, check_http_headers: true, enabled: true };
    state.editSchedule = x ? x.schedule_id : "";
    fillTargetList();
    setText($("sheet-schedule-h"), x ? "Edit schedule" : "New schedule");
    setHTML(
      $("sch-interval"),
      sortNums(new Set(INTERVALS.concat(cur.interval_seconds))).map(function (n) {
        return h`<option value="${n}">${intervalText(n)}</option>`;
      })
    );
    $("sch-interval").value = String(cur.interval_seconds);
    $("sch-ports").value = "";
    if (x) {
      loadScheduleScope(x);
    } else {
      pickMachine("sch", agent || defaultMachine());
    }
    $("sch-enabled").checked = Boolean(cur.enabled);
    setChecks("sch", cur);
    formError($("schedule-form"), "");
    renderScope("sch");
    $("sheet-schedule").showModal();
  }

  async function submitSchedule() {
    const id = state.editSchedule;
    const t = readScope("sch");
    const link = t.agent ? { agent_id: t.agent } : {};
    const body = Object.assign(link, { target_host: t.target, sync_from_inventory: t.auto, ports: t.ports, interval_seconds: Number($("sch-interval").value) }, readChecks("sch"), { enabled: $("sch-enabled").checked });
    await api(API + "/schedules" + (id ? "/" + encodeURIComponent(id) : ""), { method: id ? "PUT" : "POST", body: body });
    toast(id ? "Schedule saved" : t.target + " is audited " + intervalText(body.interval_seconds).toLowerCase());
    await sync({ fresh: true });
  }

  function openWebhookSheet() {
    $("webhook-form").reset();
    formError($("webhook-form"), "");
    $("sheet-webhook").showModal();
  }

  async function submitWebhook() {
    const name = $("hook-name").value.trim();
    let url = $("hook-url").value.trim();
    const events = Array.from($("hook-events").querySelectorAll("input:checked"), function (x) {
      return x.value;
    });
    if (!name) {
      throw new Error("Give the webhook a name.");
    }
    if (url && !/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) {
      url = "https:" + "//" + url;
    }
    let ok = false;
    try {
      const u = new URL(url);
      ok = /^https?:$/.test(u.protocol) && Boolean(u.hostname) && !/\s/.test(url);
    } catch (_) {
      ok = false;
    }
    if (!ok) {
      throw new Error("Enter the full web address that receives the alerts.");
    }
    if (!events.length) {
      throw new Error("Choose at least one event to send.");
    }
    const body = { name: name, url: url, events: events, enabled: true };
    if ($("hook-secret").value) {
      body.secret = $("hook-secret").value;
    }
    await api(API + "/webhooks", { method: "POST", body: body });
    toast(name + " added. Send a test to check it.");
    await sync({ fresh: true });
  }

  /* ---------------------------------------------------------------- *
   * Orders
   * ---------------------------------------------------------------- */

  function hostOptions() {
    return state.model.hosts.length
      ? state.model.hosts.map(function (n) {
          return h`<option value="${n.agentId}">${n.name === n.agentId ? n.name : n.name + " (" + n.agentId + ")"}</option>`;
        })
      : h`<option value="">No machines yet</option>`;
  }

  // Refreshes a select's options without losing what the operator picked.
  function keepValue(sel, options) {
    const before = sel.value;
    setHTML(sel, options);
    if (
      Array.from(sel.options).some(function (o) {
        return o.value === before;
      })
    ) {
      sel.value = before;
    }
  }

  function renderOrders() {
    const sel = $("bld-agent");
    keepValue(sel, hostOptions());
    renderBuilder();
    const t = timeline(100, false);
    setHTML(
      $("trail-body"),
      t.total
        ? h`<ul class="orders-list">${t.html}</ul>${t.total > 100 ? h`<p class="hint">Showing the latest 100 of ${t.total}.</p>` : ""}`
        : empty("activity", "No orders yet", "Each order shows when it was signed, pulled, applied and re-checked.")
    );
  }

  // Per action: allowlist field, the form field a chip fills, its name in a sentence.
  const BUILDER = {
    [FIREWALL]: { list: "ports", field: "port", noun: "firewall ports" },
    [REVOKE]: { list: "ports", field: "port", noun: "firewall ports" },
    [RELOAD]: { list: "services", field: "unit", noun: "services" },
    [MANAGE]: { list: "services", field: "unit", noun: "services" },
    [UPDATE]: { list: "packages", field: "pkg", noun: "packages" },
    [K8S_RESTART]: { list: "namespaces", field: "ns", noun: "Kubernetes namespaces" },
    [K8S_SCALE]: { list: "namespaces", field: "ns", noun: "Kubernetes namespaces" },
    [K8S_NETPOL]: { list: "namespaces", field: "ns", noun: "Kubernetes namespaces" },
  };

  // Which of the Kubernetes fields each action shows.
  const K8S_FIELDS = { [K8S_RESTART]: ["workload"], [K8S_SCALE]: ["workload", "scale"], [K8S_NETPOL]: ["policy"] };

  function isK8s(action) {
    return Boolean(K8S_FIELDS[action]);
  }

  // Fills payload.parameters for a Kubernetes action and says what is wrong with it, if anything.
  function readK8s(payload, val, host) {
    const ns = val("ns");
    const badNs = RE_K8S_NAME.test(ns) ? "" : "Enter a namespace, in lowercase letters, digits and dashes.";
    if (payload.action === K8S_NETPOL) {
      const w = { namespace: ns, policy_name: val("np"), pod_selector_key: val("selkey"), pod_selector_value: val("selval"), deny_ingress: $("bld-deny-in").checked, deny_egress: $("bld-deny-out").checked };
      payload.parameters.k8s_apply_network_policy = w;
      const shares = clusterPods(host).some(function (p) {
        return p.host_network && p.namespace === ns && p.workload_name === w.pod_selector_value;
      });
      return {
        problem:
          badNs ||
          (!RE_K8S_NAME.test(w.policy_name) ? "Name the policy, in lowercase letters, digits and dashes." : "") ||
          (!RE_LABEL_KEY.test(w.pod_selector_key) || !RE_LABEL_VALUE.test(w.pod_selector_value) ? "Enter the label that marks the pods, such as app and web." : "") ||
          (!w.deny_ingress && !w.deny_egress ? "Choose ingress, egress or both to deny." : ""),
        warn: shares ? w.pod_selector_value + " uses the host network. Most network plugins do not apply a NetworkPolicy to it." : "",
      };
    }
    const w = { namespace: ns, kind: val("kind"), name: val("wl") };
    const problem = badNs || (RE_K8S_NAME.test(w.name) ? "" : "Enter the workload name, in lowercase letters, digits and dashes.");
    if (payload.action === K8S_RESTART) {
      payload.parameters.k8s_rollout_restart = w;
      return { problem: problem, warn: "" };
    }
    w.replicas = /^\d+$/.test(val("replicas")) ? Number(val("replicas")) : NaN;
    payload.parameters.k8s_scale_workload = w;
    return {
      problem:
        (K8S_KINDS[K8S_SCALE].indexOf(w.kind) === -1 ? "A DaemonSet runs one pod on every node and cannot be scaled. Choose a Deployment or StatefulSet." : "") || problem || (validReplicas(w.replicas) ? "" : "Enter from 0 to 100 replicas."),
      warn: w.replicas === 0 ? "Stops every pod of " + w.name + ". It stays down until you scale it back up, so note how many replicas it runs now." : "",
    };
  }

  function readBuilder() {
    const val = function (id) {
      return $("bld-" + id).value.trim();
    };
    const agent = val("agent");
    const host = state.model.hostByAgent.get(agent);
    const caps = host && host.caps;
    const payload = { target_agent_id: agent, action: state.bldAction, parameters: {}, ttl_seconds: Number(val("ttl")) };
    let problem = "";
    let warn = "";
    let subject = val(BUILDER[state.bldAction].field);

    if (state.bldAction === FIREWALL || state.bldAction === REVOKE) {
      subject = Number(subject);
      payload.parameters[state.bldAction === REVOKE ? "revoke_firewall_rule" : "apply_firewall_rule"] = { direction: val("dir"), decision: val("decision"), protocol: val("proto"), source_cidr: val("cidr"), port: subject };
      if (!validPort(subject)) {
        problem = "Enter a port from 1 to 65535.";
      } else if (!RE_CIDR.test(val("cidr"))) {
        problem = "Enter a source range such as 0.0.0.0/0 or 203.0.113.0/24.";
      }
    } else if (state.bldAction === RELOAD) {
      payload.parameters.reload_service = { unit_name: subject };
      problem = RE_UNIT.test(subject) ? "" : "Enter a full unit name such as nginx.service.";
    } else if (state.bldAction === MANAGE) {
      payload.parameters.manage_service = { unit_name: subject, operation: state.bldOp };
      problem = RE_UNIT.test(subject) ? "" : "Enter a full unit name such as nginx.service.";
      warn = state.bldOp === "stop" ? subject + " stays down until something starts it again. A restart order does." : "";
    } else if (isK8s(state.bldAction)) {
      const k = readK8s(payload, val, host);
      problem = k.problem;
      warn = k.warn;
    } else {
      payload.parameters.update_package = { package_name: subject, target_version: val("ver") };
      problem = !RE_PKG.test(subject) ? "Enter a package name." : !RE_VER.test(val("ver")) ? "Enter the exact version to move to. It starts with a digit." : "";
    }
    if (!agent) {
      problem = "Enroll a starfort machine first.";
    }
    warn = (problem ? "" : sshRisk(payload)) || warn;
    let refused = "";
    if (caps && caps.readOnly) {
      refused = "Host is read-only. It will refuse this order.";
    } else if (caps && !problem && caps[BUILDER[state.bldAction].list].indexOf(subject) === -1) {
      refused = "Not in host allowlist. The machine will refuse this order.";
    }
    return { payload: payload, problem: problem, warn: warn, refused: refused, host: host, subject: subject };
  }

  function builderCaps(r) {
    const caps = r.host && r.host.caps;
    const spec = BUILDER[state.bldAction];
    if (!r.host) {
      return "";
    }
    if (!caps) {
      return h`<span class="faint">This machine has not reported its allowlist, so it may refuse the order.</span>`;
    }
    if (caps.readOnly) {
      return h`${badge("muted", "Host is read-only", "", "lock")}<span class="faint">It reports, but applies nothing.</span>`;
    }
    if (!caps[spec.list].length) {
      return h`<span class="faint">This machine allows no ${spec.noun}.</span>${spec.list === "namespaces" ? clusterHosts(r.host) : ""}`;
    }
    if (spec.list === "services" || spec.list === "packages") {
      return ""; // services and packages get their chips beside their own field
    }
    return h`<span class="caps-label">${spec.list === "namespaces" ? "Allowed namespaces" : "Allowed on this machine"}</span>${caps[spec.list].map(function (v) {
      return h`<button type="button" class="chip chip-pick ${v === r.subject ? "is-on" : ""}" data-act="bld-fill" data-field="${spec.field}" data-value="${v}" data-fk="cap-${v}" aria-pressed="${String(v === r.subject)}">${v}</button>`;
    })}`;
  }

  // The machines a Kubernetes order could go to instead. The operator chooses: it never switches by itself.
  function clusterHosts(current) {
    const others = state.model.hosts.filter(function (n) {
      return n.k8s && n !== current;
    });
    return others.length && !current.k8s
      ? h`<span class="caps-label">Machines in a cluster</span>${others.slice(0, 6).map(function (n) {
          return h`<button type="button" class="chip chip-pick" data-act="bld-fill" data-field="agent" data-value="${n.agentId}" data-fk="cap-host-${n.agentId}">${n.name}</button>`;
        })}`
      : "";
  }

  const MAX_UNITS = 10;

  function clusterPods(host) {
    return (host && host.k8s && host.k8s.pods) || [];
  }

  // One chip per workload the cluster reports, those in allowed namespaces first.
  function workloadChips(r) {
    const caps = r.host && r.host.caps;
    const kinds = K8S_KINDS[state.bldAction];
    const seen = new Map();
    clusterPods(r.host).forEach(function (p) {
      if (p.workload_name && kinds.indexOf(p.workload_kind) !== -1) {
        seen.set([p.namespace, p.workload_kind, p.workload_name].join("/"), p);
      }
    });
    const off = function (p) {
      return Boolean(caps) && (caps.readOnly || caps.namespaces.indexOf(p.namespace) === -1);
    };
    const all = Array.from(seen.values()).sort(function (a, b) {
      return Number(off(a)) - Number(off(b)) || a.namespace.localeCompare(b.namespace) || a.workload_name.localeCompare(b.workload_name);
    });
    if (!all.length) {
      return "";
    }
    const name = $(state.bldAction === K8S_NETPOL ? "bld-selval" : "bld-wl").value.trim();
    const chosen = function (p) {
      return p.namespace === r.subject && p.workload_name === name && (state.bldAction === K8S_NETPOL || p.workload_kind === $("bld-kind").value);
    };
    const shown = all.filter(function (p, i) {
      return state.allUnits || i < MAX_UNITS || chosen(p);
    });
    const rest = all.length - shown.length;
    return h`<div class="suggest-row">${badge("muted", "Workloads", "Reported by this machine")}${shown.map(function (p) {
      const on = chosen(p);
      const why = !off(p) ? p.workload_kind : caps.readOnly ? "Host is read-only" : "Not in host allowlist. Add " + p.namespace + " to allowed_k8s_namespaces in this machine's starfort config.";
      return h`<button type="button" class="chip chip-pick ${on ? "is-on" : ""} ${off(p) ? "is-restricted" : ""}" data-act="bld-workload" data-ns="${p.namespace}" data-kind="${p.workload_kind}" data-name="${p.workload_name}" data-fk="wl-${p.namespace}-${p.workload_kind}-${p.workload_name}" aria-pressed="${String(on)}" title="${why}">${off(p) ? icon("lock") : ""}<span>${p.workload_name}</span><span class="pick-proc">${p.namespace}</span></button>`;
    })}${rest > 0 || (state.allUnits && all.length > MAX_UNITS) ? h`<button type="button" class="link" data-act="bld-units" data-fk="bld-workloads" aria-expanded="${String(state.allUnits)}">${state.allUnits ? "Show fewer" : "Show " + rest + " more"}</button>` : ""}</div>`;
  }

  // Inventory does not carry pod labels, so app=<workload> is only the usual convention.
  function fillWorkload(ns, kind, name) {
    $("bld-ns").value = ns;
    $("bld-kind").value = kind;
    $("bld-wl").value = name;
    $("bld-selval").value = name;
    $("bld-np").value = ("vauban-isolate-" + name).slice(0, 63).replace(/-+$/, "");
  }

  function openK8sOrder(el) {
    state.bldAction = attr(el, "action");
    setView("remediation");
    $("bld-agent").value = attr(el, "agent");
    fillWorkload(attr(el, "ns"), attr(el, "kind"), attr(el, "name"));
    if (state.bldAction === K8S_SCALE) {
      $("bld-replicas").value = "0";
    }
    if (state.bldAction === K8S_NETPOL) {
      $("bld-selkey").value = "app";
      $("bld-deny-in").checked = true;
      $("bld-deny-out").checked = false;
    }
    renderBuilder();
    $("sign-builder-card").scrollIntoView({ block: "start" });
    document.querySelector('#starfort-actions-key [aria-checked="true"]').focus({ preventScroll: true });
  }

  function fillChip(field, value, on, restricted, note, title) {
    return h`<button type="button" class="chip chip-pick ${on ? "is-on" : ""} ${restricted ? "is-restricted" : ""}" data-act="bld-fill" data-field="${field}" data-value="${value}" data-fk="fill-${value}" aria-pressed="${String(on)}" ${title ? h`title="${title}"` : ""}>${restricted ? icon("lock") : ""}<span>${value}</span>${note ? h`<span class="pick-proc">${note}</span>` : ""}</button>`;
  }

  // Services the machine lets Vauban touch first, then the rest of what it runs.
  function unitChips(r) {
    const caps = r.host && r.host.caps;
    const allowed = caps && !caps.readOnly ? caps.services : [];
    const running = ((r.host && r.host.inventory && r.host.inventory.systemd_units) || [])
      .filter(function (u) {
        return u.active_state === "active" && RE_UNIT.test(u.name) && allowed.indexOf(u.name) === -1;
      })
      .map(function (u) {
        return u.name;
      })
      .sort();
    // Keep the chosen unit in view when the list is cut short.
    const shown = running.filter(function (u, i) {
      return state.allUnits || i < MAX_UNITS || u === r.subject;
    });
    const rest = running.length - shown.length;
    const why = !caps ? "" : caps.readOnly ? "Host is read-only" : "Not in host allowlist. Add it to allowed_services in this machine's starfort config.";
    return h`${allowed.length ? h`<div class="suggest-row">${badge("emerald", "Allowed", "This machine accepts orders for these services", "check")}${allowed.map(function (u) {
      return fillChip("unit", u, u === r.subject, false, "", "");
    })}</div>` : ""}${running.length ? h`<div class="suggest-row">${caps ? badge("muted", "Restricted", why, "lock") : badge("muted", "Running")}${shown.map(function (u) {
      return fillChip("unit", u, u === r.subject, Boolean(caps), "", why);
    })}${rest > 0 || (state.allUnits && running.length > MAX_UNITS) ? h`<button type="button" class="link" data-act="bld-units" data-fk="bld-units" aria-expanded="${String(state.allUnits)}">${state.allUnits ? "Show fewer" : "Show " + rest + " more"}</button>` : ""}</div>` : ""}`;
  }

  function installedVersion(host, name) {
    const found = ((host && host.inventory && host.inventory.packages) || []).find(function (x) {
      return x.name === name;
    });
    return found ? found.version : "";
  }

  function packageChips(r) {
    const caps = r.host && r.host.caps;
    if (!caps || !caps.packages.length) {
      return "";
    }
    return h`<div class="suggest-row">${caps.readOnly ? badge("muted", "Restricted", "Host is read-only", "lock") : badge("emerald", "Allowed", "This machine accepts updates for these packages", "check")}${caps.packages.map(function (name) {
      const v = installedVersion(r.host, name);
      return fillChip("pkg", name, name === r.subject, caps.readOnly, v, v ? "Installed: " + v : "Not reported as installed");
    })}</div>`;
  }

  function prefillRollback(o) {
    const f = rollbackPayload(o).parameters.revoke_firewall_rule;
    state.bldAction = REVOKE;
    setView("remediation");
    $("bld-agent").value = o.agentId;
    $("bld-decision").value = f.decision;
    $("bld-port").value = String(f.port);
    $("bld-proto").value = f.protocol;
    $("bld-dir").value = f.direction;
    $("bld-cidr").value = f.source_cidr;
    renderBuilder();
    $("sign-builder-card").scrollIntoView({ block: "nearest" });
    $("bld-copy-btn").focus({ preventScroll: true });
    toast("Rollback filled in. Copy the command and sign it on your workstation.");
  }

  function renderBuilder() {
    const active = state.canDispatch;
    setText($("bld-title"), active ? "Action dispatcher" : "Offline sign builder");
    $("bld-mode").className = "badge tone-" + (active ? "violet" : "muted");
    setText($("bld-mode"), active ? "Server signs" : "You sign offline");
    document.querySelectorAll("#starfort-actions-key .action-card").forEach(function (c) {
      const on = c.getAttribute("data-action") === state.bldAction;
      c.setAttribute("aria-checked", String(on));
      c.tabIndex = on ? 0 : -1;
    });
    $("bld-firewall").hidden = state.bldAction !== FIREWALL && state.bldAction !== REVOKE;
    setText($("bld-decision-label"), state.bldAction === REVOKE ? "The rule was set to" : "Verdict");
    $("bld-service").hidden = state.bldAction !== RELOAD && state.bldAction !== MANAGE;
    $("bld-op-field").hidden = state.bldAction !== MANAGE;
    pressed("bld-op", "data-op", state.bldOp);
    $("bld-package").hidden = state.bldAction !== UPDATE;
    const k8s = isK8s(state.bldAction);
    $("bld-k8s").hidden = !k8s;
    document.querySelectorAll("#bld-k8s [data-k8s]").forEach(function (el) {
      el.hidden = !k8s || K8S_FIELDS[state.bldAction].indexOf(attr(el, "k8s")) === -1;
    });
    document.querySelectorAll('#bld-k8s [data-field="replicas"]').forEach(function (b) {
      const on = attr(b, "value") === $("bld-replicas").value.trim();
      b.classList.toggle("is-on", on);
      b.setAttribute("aria-pressed", String(on));
    });
    const [labelKey, labelValue] = [$("bld-selkey").value.trim(), $("bld-selval").value.trim()];
    setHTML($("bld-np-hint"), h`Covers only pods with exactly this label, which starfort does not report. ${labelKey && RE_K8S_NAME.test($("bld-ns").value.trim()) && RE_LABEL_KEY.test(labelKey) && RE_LABEL_VALUE.test(labelValue) ? h`Check it with <code>kubectl get pods -n ${$("bld-ns").value.trim()} -l ${labelKey}=${labelValue}</code>` : ""}`);
    $("bld-key-field").hidden = active;
    $("bld-dispatch-btn").hidden = !active;
    $("bld-copy-btn").classList.toggle("btn-primary", !active);

    const r = readBuilder();
    setHTML($("bld-host-caps"), builderCaps(r));
    setHTML($("bld-unit-chips"), $("bld-service").hidden ? "" : unitChips(r));
    setHTML($("bld-wl-chips"), k8s ? workloadChips(r) : "");
    setHTML($("bld-pkg-chips"), $("bld-package").hidden ? "" : packageChips(r));
    const installed = state.bldAction === UPDATE ? installedVersion(r.host, r.subject) : "";
    setAttr($("bld-ver"), "placeholder", installed ? "Installed: " + installed : "3.0.15-1");

    const cmd = r.problem ? "" : cliCommand(r.payload, active ? "" : $("bld-key").value.trim());
    const note = r.refused || r.problem || (cmd ? r.warn : "Use a key path without spaces or shell characters.");
    $("bld-note").hidden = !note;
    $("bld-note").classList.toggle("note-warn", Boolean(r.refused || (r.warn && !r.problem)));
    setText($("bld-note"), note);
    $("bld-preview").hidden = !cmd;
    setText($("bld-preview"), cmd);
    $("bld-copy-btn").disabled = !cmd;
    $("bld-dispatch-btn").disabled = Boolean(r.problem || r.refused) || state.busy.has("builder");
  }

  /* ---------------------------------------------------------------- *
   * Enroll: a one-time token becomes one command to paste. The form is
   * plain page markup that live updates never redraw, and the command
   * lives in state.issued until the operator is done with it.
   * ---------------------------------------------------------------- */

  const API_TOKENS = API + "/enroll/tokens";
  const API_MANIFEST = "/api/v1/enroll/k8s.yaml";

  const PLATFORMS = {
    linux: { label: "Linux", icon: "server", command: "install_command", uses: "1", run: "Run this on the new server", inside: "Defends a host from the inside" },
    kubernetes: { label: "Kubernetes", icon: "helm", command: "k8s_command", uses: "10", run: "Run this against your cluster", inside: "Defends a cluster from the inside" },
    docker: { label: "Docker", icon: "box", command: "docker_command", uses: "1", run: "Run this on the Docker host", inside: "Defends a host from the inside" },
  };

  function choosePlatform(platform) {
    const e = state.enroll;
    e.platform = platform;
    if (platform === "kubernetes") {
      e.role = STARFORT; // a sapper in the cluster would not be outside
    }
    if (!e.usesTouched) {
      $("enr-uses").value = PLATFORMS[platform].uses;
    }
    renderEnrollForm();
  }

  function renderEnrollForm() {
    const e = state.enroll;
    const k8s = e.platform === "kubernetes";
    const starfort = e.role === STARFORT;
    const mark = function (act, name, value) {
      document.querySelectorAll('[data-act="' + act + '"]').forEach(function (c) {
        const on = attr(c, name) === value;
        c.setAttribute("aria-checked", String(on));
        c.tabIndex = on ? 0 : -1;
      });
    };
    mark("enr-platform", "platform", e.platform);
    mark("enr-role", "role", e.role);
    document.querySelector('[data-role="' + SAPPER + '"]').disabled = k8s;
    setText($("enr-starfort-sub"), PLATFORMS[e.platform].inside);
    setText($("enr-sapper-sub"), k8s ? "Runs outside the cluster. Choose Linux or Docker" : "Audits your perimeter from the outside");
    $("enr-cluster-field").hidden = !k8s;
    // A sapper only probes: it has no inventory mode, no order allowlist and no exposure policy.
    $("enr-mode-block").hidden = !starfort;
    setText($("enr-policy-h"), starfort ? "Map an external target, optional" : "Target this sapper may audit");
    setText($("enr-target-label"), starfort ? "External target" : "Allowed target");
    $("enr-public-field").hidden = !starfort;
    setText(
      $("enr-policy-hint"),
      starfort
        ? "Saves the exposure policy as the agent enrolls, so its first audit already knows what may be open. When a token is used more than once, only the first machine is mapped."
        : "Required. A sapper refuses every target that is not on its own list. You can add more later in its config."
    );
    pressed("enr-mode", "data-mode", e.readOnly ? "read" : "active");
    setText($("enr-mode-hint"), e.readOnly ? "The agent reports what it sees and refuses every order." : "The agent applies signed orders, and only for what you list here.");
    $("enr-allow-host").hidden = e.readOnly || k8s;
    $("enr-allow-k8s").hidden = e.readOnly || !k8s;
  }

  // Splits a list field and checks each entry the way the server will.
  function readList(id, re, what) {
    return Array.from(new Set(splitList($(id).value))).map(function (x) {
      if (!re.test(x)) {
        throw new Error("“" + x + "” is not a valid " + what + ".");
      }
      return x;
    });
  }

  function readEnroll() {
    const e = state.enroll;
    const k8s = e.platform === "kubernetes";
    const starfort = e.role === STARFORT;
    const body = { role: e.role, platform: e.platform, read_only: !starfort || e.readOnly, ttl_seconds: Number($("enr-ttl").value), max_uses: Number($("enr-uses").value) };
    const put = function (key, value) {
      if (value && value.length !== 0) {
        body[key] = value;
      }
    };
    const prefix = $("enr-prefix").value.trim();
    if (prefix && !RE_IDENT.test(prefix)) {
      throw new Error("The prefix needs at least 2 characters: letters, digits, dots, dashes or underscores.");
    }
    put("agent_id_prefix", prefix);
    if (k8s) {
      const cluster = $("enr-cluster").value.trim();
      if (cluster && !RE_K8S_NAME.test(cluster)) {
        throw new Error("Write the cluster name in lowercase letters, digits and dashes.");
      }
      put("cluster_name", cluster);
    }
    if (!body.read_only) {
      if (k8s) {
        put("allowed_k8s_namespaces", readList("enr-namespaces", RE_K8S_NAME, "namespace"));
      } else {
        put("allowed_services", readList("enr-services", RE_UNIT, "unit name. Use the full name, such as nginx.service"));
        put("allowed_firewall_ports", parsePorts($("enr-fw").value));
        put("allowed_packages", readList("enr-packages", RE_PKG, "package name"));
      }
      if (!body.allowed_k8s_namespaces && !body.allowed_services && !body.allowed_firewall_ports && !body.allowed_packages) {
        throw new Error(k8s ? "List at least one namespace, or choose read-only." : "Allow at least one service, port or package, or choose read-only.");
      }
    }
    const targets = parseTargets($("enr-target").value);
    if (targets.length > 1) {
      throw new Error("Enter one target. You can add more later.");
    }
    if (!starfort && !targets.length) {
      $("enr-policy").open = true;
      throw new Error("Enter the target this sapper may audit. It does not start without one.");
    }
    put("external_target", targets[0]);
    if (starfort) {
      put("intended_public_ports", parsePorts($("enr-public").value));
      if (body.intended_public_ports && !body.external_target) {
        $("enr-policy").open = true;
        throw new Error("Enter the external target these public ports belong to.");
      }
    }
    return body;
  }

  async function submitEnroll() {
    const epoch = state.epoch;
    const body = readEnroll();
    const res = await api(API_TOKENS, { method: "POST", body: body });
    if (epoch !== state.epoch) {
      return; // signed out meanwhile: the token must not appear on the sign-in page
    }
    state.issued = {
      id: res.token_id,
      raw: res.token || "",
      platform: body.platform,
      prefix: body.agent_id_prefix || "",
      command: res[PLATFORMS[body.platform].command] || "",
      caFingerprint: res.ca_fingerprint_sha256 || "",
      agentURL: res.public_agent_url || "",
      token: Object.assign({}, body, { max_uses: res.max_uses || body.max_uses, expires_at: res.expires_at, uses: 0 }),
      copied: false,
      joined: [],
    };
    render();
    $("enroll-issued").scrollIntoView({ block: "nearest" });
    $("issued-h").focus({ preventScroll: true });
    sync({ fresh: true });
  }

  function clearIssued() {
    state.issued = null;
    setHTML($("issued-body"), "");
    setHTML($("issued-status"), "");
  }

  async function copyIssued() {
    const x = state.issued;
    if (await copyText(x.command, "Command copied. It holds a secret, so paste it only where it should run.", "Could not copy. Select the command by hand.")) {
      x.copied = true;
    }
  }

  // The token in the address is what the server checks, so the admin bearer stays out of it.
  async function downloadManifest() {
    const x = state.issued;
    try {
      const resp = await fetch(API_MANIFEST + "?token=" + encodeURIComponent(x.raw), { cache: "no-store" });
      if (!resp.ok) {
        throw new Error("Could not download the manifest (" + resp.status + ")");
      }
      saveBlob(await resp.blob(), "k8s.yaml");
      x.copied = true;
      toast("k8s.yaml saved. It holds the token, so keep it out of version control.");
    } catch (err) {
      toast(err.message, "error"); // a refused token says nothing about the admin session
    }
  }

  function finishIssued() {
    const x = state.issued;
    const clear = function () {
      if (state.issued === x) {
        clearIssued();
        render();
        $("enr-submit").focus({ preventScroll: true });
      }
    };
    if (x.copied || joinedNow(x).count || tokenState(liveToken(x)).key !== "active") {
      clear();
      return;
    }
    askDelete("Clear this command?", "You have not copied it yet, and it cannot be shown again. The token stays valid until it expires or you revoke it.", clear, "Clear");
  }

  function noteEnrolled(ev) {
    const x = state.issued;
    const id = String(ev.agent_id || "");
    // The event does not name its token, so an agent outside the prefix is someone else's.
    if (!x || !id || id.indexOf(x.prefix) !== 0) {
      return;
    }
    if (
      !x.joined.some(function (j) {
        return j.id === id;
      })
    ) {
      x.joined.push({ id: id, at: Date.now() });
    }
    if (state.view === "enroll") {
      quietly(renderIssued);
      tickAges();
    } else {
      toast(id + " enrolled");
    }
  }

  // The listed copy of the issued token, which knows its uses and whether it was revoked.
  function liveToken(x) {
    return (
      state.data.enroll_tokens.find(function (t) {
        return t.token_id === x.id;
      }) || x.token
    );
  }

  // Who joined with this token. The server's use count settles it when another token was used at the same time.
  function joinedNow(x) {
    const uses = Number(liveToken(x).uses) || 0;
    const ids = x.joined
      .filter(function (j) {
        return uses > 0 || state.lastSync < j.at + 250;
      })
      .map(function (j) {
        return j.id;
      });
    return { ids: ids, count: Math.max(uses, ids.length) };
  }

  function tokenState(t) {
    if (t.revoked) {
      return { key: "revoked", label: "Revoked", tone: "rose" };
    }
    if (Number(t.uses) >= Number(t.max_uses)) {
      return { key: "used", label: "Used", tone: "muted" };
    }
    if (timeOf(t.expires_at) && timeOf(t.expires_at) <= Date.now()) {
      return { key: "expired", label: "Expired", tone: "muted" };
    }
    return { key: "active", label: "Active", tone: "emerald" };
  }

  function platformBadge(key) {
    const p = PLATFORMS[key] || { label: key, icon: "server" };
    return badge("violet", p.label, "", p.icon);
  }

  function roleTag(role) {
    return h`<span class="role">${icon(role === SAPPER ? "radar" : "shieldcheck")}${String(role).replace("role:", "")}</span>`;
  }

  function modeBadge(t) {
    return t.role === SAPPER ? h`<span class="faint">Probes only</span>` : t.read_only ? badge("muted", "Read-only", "", "eye") : badge("violet", "Active", tokenAllows(t), "bolt");
  }

  function tokenAllows(t) {
    return [["Services", t.allowed_services], ["Ports", t.allowed_firewall_ports], ["Packages", t.allowed_packages], ["Namespaces", t.allowed_k8s_namespaces]]
      .filter(function (x) {
        return (x[1] || []).length;
      })
      .map(function (x) {
        return x[0] + ": " + x[1].join(", ");
      })
      .join("\n");
  }

  function renderIssued() {
    const x = state.issued;
    $("enroll-issued").hidden = !x;
    $("enroll-form").hidden = Boolean(x) || state.unsupported.has("enroll_tokens");
    if (!x) {
      return;
    }
    const t = x.token;
    const p = PLATFORMS[x.platform];
    setText($("issued-h"), p.run);
    setHTML(
      $("issued-body"),
      h`${x.command ? h`<pre class="code code-lg" tabindex="0" aria-label="Install command">${x.command}</pre>` : h`<p class="note note-warn">The server returned no ${p.label} command for this token.</p>`}
      <div class="actions">
        <button type="button" class="btn btn-primary" data-act="enr-copy" data-fk="enr-copy" ${x.command ? "" : "disabled"}>${icon("copy")}Copy command</button>
        ${x.platform === "kubernetes" && x.raw ? h`<button type="button" class="btn" data-act="enr-yaml" data-fk="enr-yaml">${icon("download")}Download k8s.yaml</button>` : ""}
        <button type="button" class="btn" data-act="enr-done" data-fk="enr-done">Done / Clear</button>
      </div>
      <p class="hint">Copy it now. The token inside is shown only this once, and anyone who has it can enroll an agent until it runs out.</p>
      <div class="issued-meta">${platformBadge(x.platform)}${roleTag(t.role)}${modeBadge(t)}<span>${plural(t.max_uses, "use")}</span><span>Expires ${until(t.expires_at, "now")}</span>${x.agentURL ? h`<span>Connects to <span class="mono">${x.agentURL}</span></span>` : ""}</div>
      ${x.caFingerprint ? h`<button type="button" class="ca-pill" data-act="enr-copy-ca" data-fk="enr-ca" title="Copy. Compare it with the fingerprint the installer prints.">${icon("shieldcheck")}<span>CA SHA-256</span><span class="mono">${x.caFingerprint}</span></button>` : ""}`
    );
    const live = liveToken(x);
    const st = tokenState(live).key;
    const got = joinedNow(x);
    const more = st === "active" && got.count < live.max_uses;
    $("issued-status").classList.toggle("is-joined", got.count > 0);
    setHTML(
      $("issued-status"),
      got.count
        ? h`<span class="issued-line tone-text-emerald">${icon("check")}<b>${got.ids.length ? "Enrolled: " + got.ids.slice(-3).reverse().join(", ") + "!" : plural(got.count, "agent") + " enrolled"}</b></span><span class="issued-sub">${got.count} of ${plural(live.max_uses, "use")}${more ? ". Still listening for more." : ""}</span><button type="button" class="btn btn-sm" data-act="view" data-view="topology" data-fk="enr-arch">Open Architecture</button>`
        : st === "active"
          ? h`<span class="dot dot-violet is-waiting"></span><b>Waiting for agent to connect…</b><span class="issued-sub">This updates by itself. You can leave the page open.</span>`
          : h`<span class="issued-line tone-text-amber">${icon("alert")}<b>${st === "revoked" ? "This token was revoked" : "This token expired before anyone used it"}</b></span><span class="issued-sub">Clear it and generate a new command.</span>`
    );
  }

  function tokenRow(t) {
    const st = tokenState(t);
    const max = Number(t.max_uses) || 1;
    const used = Math.min(max, Number(t.uses) || 0);
    const name = t.cluster_name || t.agent_id_prefix;
    const both = t.cluster_name && t.agent_id_prefix;
    return h`<tr class="${st.key === "active" ? "" : "is-spent"}">
      <td data-label="Platform">${platformBadge(t.platform)}</td>
      <td data-label="Role">${roleTag(t.role)}</td>
      <td data-label="Prefix / cluster">${name ? h`<span class="mono token-name">${name}${both ? h`<span class="faint">${t.agent_id_prefix}</span>` : ""}</span>` : h`<span class="faint">Any</span>`}</td>
      <td data-label="Mode">${modeBadge(t)}</td>
      <td data-label="Uses"><span class="uses"><span>${used} / ${max}</span><svg class="bar bar-violet" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect class="bar-bg" width="100" height="4"/><rect class="bar-fill" width="${((used / max) * 100).toFixed(1)}" height="4"/></svg></span></td>
      <td data-label="Expires">${st.key === "active" ? until(t.expires_at, "Expired") : st.key === "expired" ? ago(t.expires_at) : h`<span class="faint">Closed</span>`}</td>
      <td data-label="Status">${badge(st.tone, st.label)}</td>
      <td class="cell-actions">${st.key === "active" ? h`<button type="button" class="btn btn-sm btn-danger" data-act="token-revoke" data-id="${t.token_id}" data-fk="revoke-${t.token_id}" ${state.busy.has("token:" + t.token_id) ? "disabled" : ""}>Revoke</button>` : ""}</td>
    </tr>`;
  }

  const MAX_TOKENS = 50;

  function renderEnroll() {
    const off = state.unsupported.has("enroll_tokens");
    $("enroll-off").hidden = !off;
    setHTML($("enroll-off"), off ? empty("drift", "Enrollment is not available on this server", "Update vauban-server, or issue a certificate by hand with vauban-server pki issue.") : "");
    renderEnrollForm();
    renderIssued();
    $("tokens-body").parentElement.hidden = off;
    const active = function (t) {
      return tokenState(t).key === "active" ? 0 : 1;
    };
    const list = state.data.enroll_tokens.slice().sort(function (a, b) {
      return active(a) - active(b) || timeOf(b.created_at) - timeOf(a.created_at);
    });
    setHTML(
      $("tokens-body"),
      list.length
        ? h`<div class="table-wrap table-flat"><table class="table"><thead><tr><th>Platform</th><th>Role</th><th>Prefix / cluster</th><th>Mode</th><th>Uses</th><th>Expires</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${list.slice(0, MAX_TOKENS).map(tokenRow)}</tbody></table></div>${list.length > MAX_TOKENS ? h`<p class="hint tokens-more">Showing ${MAX_TOKENS} of ${list.length}, active ones first.</p>` : ""}`
        : empty("enroll", "No enrollment tokens", "Each command you generate is listed here, so you can see who used it and revoke it early.")
    );
  }

  function revokeToken(el) {
    const id = attr(el, "id");
    const t = state.data.enroll_tokens.find(function (x) {
      return x.token_id === id;
    });
    if (!t) {
      return;
    }
    const name = t.cluster_name || t.agent_id_prefix;
    askDelete(
      "Revoke this token?",
      "The " + (PLATFORMS[t.platform] || { label: "install" }).label + " command" + (name ? " for " + name : "") + " stops working at once. Agents that already enrolled stay connected.",
      function () {
        change("token:" + id, async function () {
          await api(API_TOKENS + "/" + encodeURIComponent(id), { method: "DELETE" });
          return "Token revoked";
        });
      },
      "Revoke"
    );
  }

  /* ---------------------------------------------------------------- *
   * Access
   * ---------------------------------------------------------------- */

  function modeCopy(active) {
    return active
      ? "The server signs typed orders. Agents pull them and apply only what their own allowlist permits."
      : "You sign orders on your own workstation with vauban-ctl. The server holds no signing key.";
  }

  function modeCard(active) {
    const on = state.canDispatch === active;
    return h`<article class="mode-card ${on ? "is-current" : ""}"><header>${icon(active ? "bolt" : "lock")}<h2>${active ? "Active control" : "Offline signing"}</h2>${on ? badge("violet", "Current") : ""}</header><p>${modeCopy(active)}</p><p class="mono mode-flag">vauban-server -mode ${active ? "active" : "offline"}</p></article>`;
  }

  function agentRow(a) {
    return h`<tr>
      <td data-label="Agent"><span class="agent-cell"><span class="dot ${isOnline(a.last_seen_at) ? "dot-emerald" : "dot-muted"}"></span><span class="mono">${a.agent_id}</span></span></td>
      <td data-label="Role"><span class="role">${icon(a.role === "role:sapper" ? "radar" : "server")}${String(a.role).replace("role:", "")}</span></td>
      <td data-label="Hostname">${a.hostname || h`<span class="faint">Not reported</span>`}</td>
      <td data-label="Version"><span class="mono">${a.version || "unknown"}</span></td>
      <td data-label="Last check-in">${ago(a.last_seen_at)}</td>
      <td data-label="First seen">${ago(a.registered_at)}</td>
    </tr>`;
  }

  function renderAccess() {
    setHTML($("mode-cards"), h`${modeCard(false)}${modeCard(true)}<p class="hint">The mode is set when vauban-server starts. It cannot be changed from the console.</p>`);
    const agents = state.data.agents.slice().sort(function (a, b) {
      return b.role.localeCompare(a.role) || a.agent_id.localeCompare(b.agent_id);
    });
    setHTML(
      $("agents-body"),
      agents.length
        ? h`<div class="table-wrap table-flat"><table class="table"><thead><tr><th>Agent</th><th>Role</th><th>Hostname</th><th>Version</th><th>Last check-in</th><th>First seen</th></tr></thead><tbody>${agents.map(agentRow)}</tbody></table></div>`
        : empty("server", "No agents enrolled", "Create a one-line install command, or issue a certificate by hand with vauban-server pki issue.", enrollButton("access-enroll"))
    );
    setHTML(
      $("crl-body"),
      state.data.revocations.length
        ? h`<ul class="crl">${state.data.revocations.map(function (r) {
            return h`<li><span class="mono crl-serial">${r.serial_hex}</span><span>${r.reason || "No reason given"}</span><span class="push">${ago(r.revoked_at)}</span></li>`;
          })}</ul>`
        : empty("shieldcheck", "Nothing revoked", "A revoked certificate is refused on its next request.")
    );
  }

  /* ---------------------------------------------------------------- *
   * Sheets
   * ---------------------------------------------------------------- */

  function formError(form, message) {
    const el = form.querySelector(".form-error");
    el.textContent = message || "";
    el.hidden = !message;
  }

  function splitList(raw) {
    return String(raw).split(/[\s,]+/).filter(Boolean);
  }

  function parsePorts(raw) {
    const out = new Set();
    splitList(raw).forEach(function (p) {
      if (!/^\d+$/.test(p) || !validPort(Number(p))) {
        throw new Error("“" + p + "” is not a port. Use numbers from 1 to 65535.");
      }
      out.add(Number(p));
    });
    return sortNums(out);
  }

  function parseTargets(raw) {
    const out = [];
    splitList(raw).forEach(function (t) {
      if (!RE_TARGET.test(t)) {
        throw new Error("“" + t + "” is not a hostname or IP. Leave out the scheme, port and path.");
      }
      if (!includesTarget(out, t)) {
        out.push(t);
      }
    });
    return out;
  }

  function fillTargetList() {
    const known = state.data.reports.map(function (r) {
      return r.target_host;
    });
    state.data.policies.forEach(function (p) {
      (p.external_targets || []).forEach(function (t) {
        if (!includesTarget(known, t)) {
          known.push(t);
        }
      });
    });
    setHTML(
      $("audit-targets"),
      known.map(function (t) {
        return h`<option value="${t}"></option>`;
      })
    );
  }

  // For a target, a machine, or neither: then the first mapped machine is offered.
  function openAuditSheet(target, agent) {
    fillTargetList();
    $("audit-form").reset();
    pickMachine("audit", agent || state.model.owners.get(lower(target)) || (target ? "" : defaultMachine()), target);
    const p = scopes.audit;
    const at = p.target || target;
    if (!p.agent && target) {
      $("audit-ports").value = portsToAudit(target).join(", ");
    }
    if (at) {
      setChecks("audit", checksFor(at));
    }
    formError($("audit-form"), "");
    renderScope("audit");
    $("sheet-audit").showModal();
  }

  function fillPolicySheet() {
    const extra = $("sheet-policy").getAttribute("data-target");
    const cur = currentPolicy($("policy-agent").value);
    if (extra && !includesTarget(cur.targets, extra)) {
      cur.targets.push(extra);
    }
    $("policy-targets").value = cur.targets.join(", ");
    pickMachine("policy", $("policy-agent").value);
    scopes.policy.picked = new Set(cur.ports);
    renderScope("policy");
  }

  function openPolicySheet(target) {
    if (!state.model.hosts.length) {
      toast("Enroll a starfort machine before mapping targets.", "error");
      return;
    }
    setHTML($("policy-agent"), hostOptions());
    $("sheet-policy").setAttribute("data-target", target);
    fillPolicySheet();
    formError($("policy-form"), "");
    $("sheet-policy").showModal();
  }

  // The console must never hold signing keys, not even in a text field.
  function rejectKeyMaterial(text) {
    if (!/PRIVATE\s+KEY/i.test(text)) {
      return false;
    }
    $("task-form").reset();
    formError($("task-form"), "That is a private key. It was cleared and not sent. Keep it on your signing workstation, and replace it if you do not trust this browser.");
    return true;
  }

  async function submitForm(form, work) {
    const btn = form.querySelector("[type=submit]");
    formError(form, "");
    btn.disabled = true;
    try {
      await work();
      const dialog = form.closest("dialog");
      if (dialog) {
        dialog.close();
      }
    } catch (err) {
      if (err.status === 401) {
        handleWriteError(err);
      } else {
        formError(form, err.message);
      }
    } finally {
      btn.disabled = false;
    }
  }

  async function submitAudit() {
    const t = readScope("audit");
    await postAudit(t.target, t.ports, readChecks("audit"));
    toast("Audit queued for " + t.target);
    await sync({ fresh: true });
  }

  async function submitPolicy() {
    const agent = $("policy-agent").value;
    takeExtra("policy");
    await savePolicy(agent, parseTargets($("policy-targets").value), chosenPorts(scopes.policy));
    toast("Policy saved");
    if (state.view === "topology") {
      select("host:" + agent);
    }
  }

  async function submitTask(text) {
    let task;
    try {
      task = JSON.parse(text);
    } catch (_) {
      throw new Error("That is not valid JSON. Paste the whole file vauban-ctl wrote.");
    }
    if (!task || !task.signature) {
      throw new Error("This task has no signature. Sign it with vauban-ctl first.");
    }
    const res = await api(API + "/tasks", { method: "POST", body: task });
    toast("Order " + res.task_id + " accepted");
    await sync({ fresh: true });
  }

  /* ---------------------------------------------------------------- *
   * Fleet search
   * ---------------------------------------------------------------- */

  function searchHits(query) {
    const words = lower(query).split(/\s+/).filter(Boolean);
    const m = state.model;
    const hits = [];
    const add = function (text, hit) {
      const t = lower(text.join(" "));
      if (
        words.every(function (w) {
          return t.indexOf(w) !== -1;
        })
      ) {
        hits.push(hit);
      }
    };
    m.hosts.forEach(function (n) {
      add(["machine", n.name, n.agentId, n.os, n.k8s ? "kubernetes " + n.k8s.cluster_name : ""].concat(hostTargets(n)), { icon: "server", title: n.name, sub: n.agentId, id: n.id });
    });
    m.sappers.forEach(function (n) {
      add(["sapper auditor", n.agentId], { icon: "radar", title: n.agentId, sub: "Auditor", id: n.id });
    });
    m.targets.forEach(function (n) {
      add(["target unmapped", n.name], { icon: "globe", title: n.name, sub: "Unmapped target", id: n.id });
    });
    if (words.length) {
      m.open.forEach(function (f) {
        const d = describeFinding(f);
        const host = m.hostByAgent.get(f.owner);
        const where = host ? host.name : f.target_host;
        add(["finding", d.title, f.target_host, ":" + f.port, where], { icon: d.icon, title: d.title + (f.port ? " on :" + f.port : ""), sub: where, id: host ? host.id : "target:" + f.target_host, tab: "issues" });
      });
      m.hosts.concat(m.targets).forEach(function (n) {
        n.ports.forEach(function (p) {
          const k = PORT_KINDS[p.kind];
          add(["port", ":" + p.port, p.proto, p.process, k.label, n.name], { icon: k.icon, title: ":" + p.port + " " + p.process, sub: n.name + ", " + k.label.toLowerCase(), id: n.id, port: p.key, tab: "ports" });
        });
      });
      m.hosts.forEach(function (n) {
        clusterPods(n).forEach(function (p) {
          add(["pod", p.name, p.namespace, n.name], { icon: "helm", title: p.name, sub: "Pod in " + p.namespace, id: n.id, tab: "kubernetes", query: p.name });
        });
      });
    }
    return hits.slice(0, 30);
  }

  function renderSearch() {
    state.searchHits = searchHits($("search-input").value);
    state.searchIndex = Math.max(0, Math.min(state.searchIndex, state.searchHits.length - 1));
    setHTML(
      $("search-results"),
      state.searchHits.length
        ? state.searchHits.map(function (x, i) {
            return h`<button type="button" role="option" id="hit-${i}" tabindex="-1" class="hit" aria-selected="${String(i === state.searchIndex)}" data-act="search-go" data-index="${i}">${icon(x.icon)}<span class="hit-title">${x.title}</span><span class="hit-sub">${x.sub}</span></button>`;
          })
        : h`<p class="palette-empty">Nothing in the fleet matches.</p>`
    );
    const cur = $("hit-" + state.searchIndex);
    $("search-input").setAttribute("aria-activedescendant", cur ? cur.id : "");
    if (cur) {
      cur.scrollIntoView({ block: "nearest" });
    }
  }

  function openSearch() {
    $("search-input").value = "";
    state.searchIndex = 0;
    $("search-dialog").showModal();
    renderSearch();
    $("search-input").focus();
  }

  function goToHit(i) {
    const x = state.searchHits[i];
    if (x) {
      $("search-dialog").close();
      openInspector(x.id, { tab: x.tab, port: x.port, query: x.query });
    }
  }

  /* ---------------------------------------------------------------- *
   * Toasts, tooltip, clipboard
   * ---------------------------------------------------------------- */

  function toast(message, tone) {
    const error = tone === "error";
    const box = $("toast-stack");
    const el = document.createElement("div");
    el.className = "toast" + (error ? " toast-error" : "");
    setHTML(el, h`<span class="tone-text-${error ? "rose" : "emerald"}">${icon(error ? "alert" : "check")}</span><p>${message}</p><button type="button" class="icon-btn" aria-label="Dismiss">${icon("close")}</button>`);
    const remove = function () {
      el.remove();
    };
    el.lastElementChild.addEventListener("click", remove);
    box.appendChild(el);
    while (box.children.length > 4) {
      box.firstElementChild.remove();
    }
    window.setTimeout(remove, error ? 9000 : 5000);
  }

  // Placed with SVG geometry attributes: the CSP and house rules forbid inline styles.
  function showTip(el) {
    const text = $("tip-text");
    text.textContent = el.getAttribute("data-tip");
    $("tip-layer").classList.add("is-on");
    const r = el.getBoundingClientRect();
    const x = Math.max(8, Math.min(window.innerWidth - text.offsetWidth - 8, r.left + r.width / 2 - text.offsetWidth / 2));
    const below = r.bottom + 8;
    const y = below + text.offsetHeight > window.innerHeight ? r.top - text.offsetHeight - 8 : below;
    $("tip-box").setAttribute("x", String(Math.round(x)));
    $("tip-box").setAttribute("y", String(Math.round(y)));
  }

  function hideTip() {
    $("tip-layer").classList.remove("is-on");
  }

  // Plain-HTTP management addresses are not secure contexts, so the clipboard API may be absent.
  function legacyCopy(text) {
    const ta = document.createElement("textarea");
    ta.className = "sr-only";
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }

  async function copyText(text, done, failed) {
    let ok = Boolean(text);
    if (ok) {
      try {
        await navigator.clipboard.writeText(text);
      } catch (_) {
        ok = legacyCopy(text);
      }
    }
    toast(ok ? done : failed || "Could not copy. Open Orders to select the command by hand.", ok ? "" : "error");
    return ok;
  }

  /* ---------------------------------------------------------------- *
   * Actions
   * ---------------------------------------------------------------- */

  function attr(el, name) {
    return el.getAttribute("data-" + name) || "";
  }

  function hostOf(el) {
    return state.model.hostByAgent.get(attr(el, "agent"));
  }

  function portOf(el, host) {
    const key = attr(el, "port");
    return (
      host.ports.find(function (p) {
        return p.key === key;
      }) || { key: key, port: Number(key), proto: "tcp", outside: null }
    );
  }

  const actions = {
    view: (el) => setView(attr(el, "view")),
    sync: async function () {
      if (await sync({ fresh: true })) {
        toast("Fleet synced");
      }
      if (state.authed && (stream.status === "retry" || stream.status === "polling")) {
        openStream();
      }
    },
    "sign-out": () => signOut(""),
    "search-open": openSearch,
    "search-go": (el) => goToHit(Number(attr(el, "index"))),
    "arch-mode": function (el) {
      state.archMode = attr(el, "mode");
      render();
      if (!canvas.touched) {
        fitView(false);
      }
    },
    "port-filter": function (el) {
      state.portFilter = attr(el, "filter");
      render();
    },
    "finding-filter": function (el) {
      state.findingFilter = attr(el, "filter");
      render();
    },
    "zoom-fit": () => fitView(true),
    "zoom-in": () => zoomStep(1.25),
    "zoom-out": () => zoomStep(0.8),
    "layout-reset": function () {
      canvas.positions = {};
      savePositions();
      render();
      fitView(true);
    },
    tray: function () {
      state.trayOpen = !state.trayOpen;
      render();
    },
    select: (el) => select(attr(el, "id")),
    "open-host": (el) => openInspector(attr(el, "id"), state.view === "findings" ? { tab: "issues" } : {}),
    "open-port": (el) => select(attr(el, "id"), { port: attr(el, "port"), tab: "ports" }),
    "open-k8s": (el) => openInspector(attr(el, "id"), { tab: "kubernetes", query: attr(el, "query") }),
    "k8s-order": openK8sOrder,
    "bld-workload": function (el) {
      fillWorkload(attr(el, "ns"), attr(el, "kind"), attr(el, "name"));
      renderBuilder();
    },
    "enr-platform": function (el) {
      choosePlatform(attr(el, "platform"));
    },
    "enr-role": function (el) {
      state.enroll.role = attr(el, "role");
      $("enr-policy").open = state.enroll.role === SAPPER || Boolean($("enr-target").value.trim());
      renderEnrollForm();
    },
    "enr-mode": function (el) {
      state.enroll.readOnly = attr(el, "mode") === "read";
      renderEnrollForm();
    },
    "enr-copy": copyIssued,
    "enr-copy-ca": () => copyText(state.issued.caFingerprint, "Fingerprint copied", "Could not copy. Select the fingerprint by hand."),
    "enr-yaml": downloadManifest,
    "enr-done": finishIssued,
    "token-revoke": revokeToken,
    "inspector-close": closeInspector,
    "insp-tab": function (el) {
      state.inspTab = attr(el, "tab");
      state.focusPort = "";
      render();
      $("insp-body").scrollTop = 0;
    },
    "inv-tab": function (el) {
      state.invTab = attr(el, "tab");
      state.invQuery = "";
      render();
    },
    block: function (el) {
      const host = hostOf(el);
      const p = portOf(el, host);
      guardedDispatch(blockPayload(host, p), "block:" + host.agentId + ":" + p.key);
    },
    "copy-block": function (el) {
      const host = hostOf(el);
      const p = portOf(el, host);
      copyText(cliCommand(blockPayload(host, p)), isSSH(host, p.port) ? "Copied. This blocks SSH, so make sure you have another way in." : "Block command copied. Run it on your signing workstation.");
    },
    reload: (el) => dispatch(reloadPayload(attr(el, "agent"), attr(el, "unit")), "reload:" + attr(el, "agent") + ":" + attr(el, "unit")),
    "copy-reload": (el) => copyText(cliCommand(reloadPayload(attr(el, "agent"), attr(el, "unit"))), "Reload command copied. Run it after the host config is fixed."),
    allow: function (el) {
      el.disabled = true;
      changePolicyPort(attr(el, "agent"), Number(attr(el, "port")), true, attr(el, "target")).finally(function () {
        el.disabled = false;
      });
    },
    disallow: (el) => changePolicyPort(attr(el, "agent"), Number(attr(el, "port")), false, ""),
    "policy-edit": function (el) {
      const host = hostOf(el);
      state.policyDraft = state.policyDraft
        ? null
        : { agentId: host.agentId, targets: hostTargets(host).join(", "), ports: currentPolicy(host.agentId).ports.join(", "), error: "", saving: false };
      render();
      if (state.policyDraft) {
        $("draft-targets").focus();
      }
    },
    "policy-cancel": function () {
      state.policyDraft = null;
      render();
    },
    reaudit: (el) => reaudit(hostTargets(hostOf(el)), attr(el, "agent")),
    "audit-target": (el) => reaudit([attr(el, "target")]),
    "audit-open": (el) => openAuditSheet("", attr(el, "agent")),
    "campaign-open": function (el) {
      pickMachine("cmp", attr(el, "agent"));
      scopes.cmp.touched = true;
      setView("campaigns");
      $("campaign-form").scrollIntoView({ block: "start" });
      $("cmp-machine").focus({ preventScroll: true });
    },
    "scope-target": (el) =>
      touchScope(el, function (p) {
        p.target = attr(el, "target");
      }),
    "port-preset": (el) =>
      touchScope(el, function (p, host) {
        p.preset = attr(el, "preset");
        p.picked = new Set(presetPorts(p.preset, host));
      }),
    "port-pick": (el) =>
      touchScope(el, function (p) {
        const port = Number(attr(el, "port"));
        const had = p.picked.delete(port);
        if (!p.pinned.delete(port) && !had) {
          p.picked.add(port);
        }
      }),
    "port-unpin": function (el) {
      const prefix = attr(el, "scope");
      touchScope(el, function (p) {
        p.picked.delete(Number(attr(el, "port")));
        p.pinned.delete(Number(attr(el, "port")));
      });
      $(prefix + "-extra").focus();
    },
    "port-add": (el) => addExtra(attr(el, "scope")),
    "sch-auto": function () {
      scopes.sch.auto = !scopes.sch.auto;
      renderScope("sch");
    },
    "map-target": (el) => openPolicySheet(attr(el, "target")),
    "task-open": function () {
      formError($("task-form"), "");
      $("sheet-task").showModal();
    },
    "bld-action": function (el) {
      state.bldAction = attr(el, "action");
      renderBuilder();
    },
    "bld-fill": function (el) {
      $("bld-" + attr(el, "field")).value = attr(el, "value");
      renderBuilder();
    },
    "bld-units": function () {
      state.allUnits = !state.allUnits;
      renderBuilder();
    },
    "bld-op": function (el) {
      state.bldOp = attr(el, "op");
      renderBuilder();
    },
    rollback: function (el) {
      const o = state.model.orders.find(function (x) {
        return x.id === attr(el, "id");
      });
      if (!o) {
        return;
      }
      if (state.canDispatch) {
        guardedDispatch(rollbackPayload(o), "rollback:" + o.id);
      } else {
        prefillRollback(o);
      }
    },
    history: function (el) {
      const target = attr(el, "target");
      if (!state.history.delete(lower(target))) {
        state.history.set(lower(target), { loading: false, error: "", reports: null });
        loadHistory(target);
      }
      render();
    },
    playbook: function (el) {
      state.playbook = attr(el, "template");
      renderLauncher();
    },
    "campaign-toggle": function (el) {
      const id = attr(el, "id");
      if (!state.openCampaigns.delete(id)) {
        state.openCampaigns.add(id);
      }
      render();
    },
    "campaign-export": (el) => exportCampaign(attr(el, "id"), attr(el, "format")),
    "schedule-open": (el) => openScheduleSheet(null, attr(el, "agent")),
    "schedule-edit": (el) => openScheduleSheet(findSchedule(attr(el, "id"))),
    "schedule-toggle": function (el) {
      const x = findSchedule(attr(el, "id"));
      const on = !x.enabled;
      change("schedule:" + x.schedule_id, async function () {
        await api(API + "/schedules/" + encodeURIComponent(x.schedule_id), { method: "PUT", body: Object.assign(scheduleBody(x), { enabled: on }) });
        return on ? x.target_host + " is audited " + intervalText(x.interval_seconds).toLowerCase() : "Schedule for " + x.target_host + " paused";
      });
    },
    "schedule-delete": function (el) {
      const x = findSchedule(attr(el, "id"));
      askDelete("Delete this schedule?", x.target_host + " will no longer be audited " + intervalText(x.interval_seconds).toLowerCase() + ". Past reports are kept.", function () {
        change("schedule:" + x.schedule_id, async function () {
          await api(API + "/schedules/" + encodeURIComponent(x.schedule_id), { method: "DELETE" });
          return "Schedule deleted";
        });
      });
    },
    "webhook-open": openWebhookSheet,
    "webhook-test": function (el) {
      const x = findWebhook(attr(el, "id"));
      change("webhook:" + x.webhook_id, async function () {
        const res = await api(API + "/webhooks/" + encodeURIComponent(x.webhook_id) + "/test", { method: "POST" });
        if (res.ok === false) {
          toast(x.name + " did not accept the test" + (res.status ? ": " + res.status : ""), "error");
          return "";
        }
        return "Test delivered to " + x.name;
      });
    },
    "webhook-delete": function (el) {
      const x = findWebhook(attr(el, "id"));
      askDelete("Delete this webhook?", x.name + " stops receiving alerts.", function () {
        change("webhook:" + x.webhook_id, async function () {
          await api(API + "/webhooks/" + encodeURIComponent(x.webhook_id), { method: "DELETE" });
          return "Webhook deleted";
        });
      });
    },
    "confirm-go": function () {
      const run = state.pendingConfirm;
      $("confirm-modal").close();
      if (run) {
        run();
      }
    },
    "bld-copy": () => copyText($("bld-preview").textContent, "Command copied"),
    "ssh-confirm": function () {
      const g = state.pendingGuard;
      $("ssh-guard-modal").close();
      if (g) {
        dispatch(g.payload, g.busyKey);
      }
    },
    "close-dialog": (el) => el.closest("dialog").close(),
  };

  function closeInspector() {
    const back = "card-" + state.selected;
    select("");
    if (!canvas.touched) {
      fitView(true); // undo the pan that made room for the panel
    }
    const title = findByKey($("layer-nodes"), back);
    if (title) {
      title.focus({ preventScroll: true });
    }
  }

  // Arrow keys move between options in tab lists and radio groups.
  function arrowNav(ev) {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[ev.key];
    const group = step && ev.target.closest("[role=tablist], [role=radiogroup]");
    if (!group) {
      return;
    }
    ev.preventDefault();
    const items = Array.from(group.querySelectorAll("[role=tab], [role=radio]"));
    const next = items[(items.indexOf(ev.target) + step + items.length) % items.length];
    next.focus();
    next.click();
  }

  function onKey(ev) {
    arrowNav(ev);
    if (!state.authed || ev.ctrlKey || ev.metaKey || ev.altKey || document.querySelector("dialog[open]")) {
      return;
    }
    if (ev.key === "Escape") {
      hideTip();
      if (state.policyDraft) {
        actions["policy-cancel"]();
      } else if (state.selected) {
        closeInspector();
      } else if (state.trayOpen) {
        actions.tray();
      }
    } else if (ev.target.matches("input, textarea, select")) {
      return;
    } else if (ev.key === "/") {
      ev.preventDefault();
      openSearch();
    } else if (ev.key === "r") {
      actions.sync();
    }
  }

  /* ---------------------------------------------------------------- *
   * Wiring
   * ---------------------------------------------------------------- */

  function bindAuth() {
    $("auth-reveal").addEventListener("click", function () {
      const inp = $("auth-token");
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      this.setAttribute("aria-pressed", String(show));
      this.setAttribute("aria-label", show ? "Hide token" : "Show token");
    });
    $("auth-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const token = $("auth-token").value.trim();
      if (!token) {
        showGate(true, "Enter your admin token.");
        return;
      }
      if (/[^\x21-\x7e]/.test(token)) {
        showGate(true, "The token contains characters that cannot be sent. Copy it again.");
        return;
      }
      const btn = $("auth-submit");
      btn.disabled = true;
      setText(btn, "Signing in…");
      if (await sync({ token: token, fresh: true })) {
        $("auth-token").value = "";
        $("auth-token").type = "password";
      }
      btn.disabled = false;
      setText(btn, "Sign in");
    });
  }

  function bindInspector() {
    $("insp-body").addEventListener("input", function (ev) {
      const field = attr(ev.target, "draft");
      if (ev.target.id === "inv-query") {
        state.invQuery = ev.target.value;
        renderInspector();
        tickAges();
      } else if (ev.target.id === "k8s-query") {
        state.k8sQuery = ev.target.value;
        renderInspector();
        tickAges();
      } else if (field && state.policyDraft) {
        state.policyDraft[field] = ev.target.value;
      }
    });
    $("insp-body").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const d = state.policyDraft;
      if (!d || d.saving) {
        return;
      }
      try {
        const targets = parseTargets(d.targets);
        const ports = parsePorts(d.ports);
        d.error = "";
        d.saving = true;
        render();
        await savePolicy(d.agentId, targets, ports);
        toast("Policy saved");
        if (state.policyDraft === d) {
          state.policyDraft = null;
        }
      } catch (err) {
        d.saving = false;
        d.error = err.message;
        if (err.status === 401) {
          handleWriteError(err);
        }
      }
      render();
    });
  }

  function bindSearch() {
    $("search-input").addEventListener("input", function () {
      state.searchIndex = 0;
      renderSearch();
    });
    $("search-input").addEventListener("keydown", function (ev) {
      const n = state.searchHits.length;
      if ((ev.key === "ArrowDown" || ev.key === "ArrowUp") && n) {
        ev.preventDefault();
        state.searchIndex = (state.searchIndex + (ev.key === "ArrowDown" ? 1 : n - 1)) % n;
        renderSearch();
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        goToHit(state.searchIndex);
      }
    });
  }

  function bindForms() {
    const builder = $("sign-builder-card");
    builder.addEventListener("input", renderBuilder);
    builder.addEventListener("submit", function (ev) {
      ev.preventDefault();
      const r = readBuilder();
      if (state.canDispatch && !r.problem && !r.refused) {
        guardedDispatch(r.payload, "builder");
      }
    });

    $("audit-target").addEventListener("change", function () {
      if (!$("audit-ports").value.trim()) {
        $("audit-ports").value = portsToAudit(this.value.trim()).join(", ");
      }
    });
    $("audit-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      submitForm(this, submitAudit);
    });

    $("campaign-form").addEventListener("input", renderLauncher);
    ["audit", "sch", "cmp"].forEach(function (prefix) {
      const choose = function () {
        const agent = this.value;
        if (agent === scopes[prefix].agent) {
          return;
        }
        touchScope(this, function (p) {
          const manual = Boolean(p.agent) && !p.auto;
          pickMachine(prefix, agent);
          p.auto = p.auto && !manual;
        });
        formError(this.form, "");
      };
      // "input" comes first and bubbles to the form, whose redraw would restore the old choice.
      $(prefix + "-machine").addEventListener("input", choose);
      $(prefix + "-machine").addEventListener("change", choose);
    });
    Object.keys(scopes).forEach(function (prefix) {
      $(prefix + "-extra").addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault(); // adds the port, does not send the form
          addExtra(prefix);
        }
      });
    });
    $("campaign-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (state.busy.has("campaign")) {
        return;
      }
      state.busy.add("campaign");
      await submitForm(this, submitCampaign);
      state.busy.delete("campaign");
      if (state.view === "campaigns") {
        render();
      }
    });
    $("schedule-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      submitForm(this, submitSchedule);
    });
    $("sch-target").addEventListener("change", function () {
      if (!$("sch-ports").value.trim()) {
        $("sch-ports").value = portsToAudit(this.value.trim()).join(", ");
      }
    });
    $("webhook-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      submitForm(this, submitWebhook);
    });
    $("sheet-webhook").addEventListener("close", function () {
      $("webhook-form").reset(); // the secret must not linger in the page
    });

    $("policy-agent").addEventListener("change", fillPolicySheet);
    $("policy-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      submitForm(this, submitPolicy);
    });

    $("enroll-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      submitForm(this, submitEnroll);
    });
    $("enr-uses").addEventListener("change", function () {
      state.enroll.usesTouched = true;
    });

    $("sheet-task").addEventListener("close", function () {
      $("task-form").reset();
    });
    $("task-json").addEventListener("input", function () {
      rejectKeyMaterial(this.value);
    });
    $("task-file").addEventListener("change", async function () {
      const file = this.files[0];
      if (!file) {
        return;
      }
      if (file.size > 65536) {
        $("task-form").reset();
        formError($("task-form"), "That file is too large to be a signed task.");
        return;
      }
      const text = await file.text();
      if (!rejectKeyMaterial(text)) {
        $("task-json").value = text;
      }
    });
    $("task-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      const text = $("task-json").value.trim();
      if (!rejectKeyMaterial(text)) {
        submitForm(this, function () {
          return submitTask(text);
        });
      }
    });

    const armRevoke = function () {
      $("rev-submit").disabled = !($("rev-confirm").checked && $("rev-serial").value.trim());
    };
    $("revoke-form").addEventListener("input", armRevoke);
    $("revoke-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      // openssl prints "serial=0A1B..." and some tools add colons.
      const serial = $("rev-serial").value.trim().replace(/^serial=/i, "").replace(/:/g, "");
      if ($("rev-submit").disabled) {
        return;
      }
      if (!/^(0x)?[0-9a-fA-F]+$/.test(serial)) {
        toast("The serial must be hexadecimal.", "error");
        return;
      }
      $("rev-submit").disabled = true;
      try {
        await api(API + "/revocations", { method: "POST", body: { serial_hex: serial, reason: $("rev-reason").value.trim() } });
        this.reset();
        toast("Certificate revoked");
        await sync({ fresh: true });
      } catch (err) {
        handleWriteError(err);
      }
      armRevoke();
    });
  }

  function bind() {
    document.querySelectorAll("[data-icon]").forEach(function (el) {
      el.insertAdjacentHTML("afterbegin", icon(attr(el, "icon")).s);
    });
    document.addEventListener("click", function (ev) {
      const el = ev.target.closest("[data-act]");
      if (el && !el.disabled) {
        actions[attr(el, "act")](el);
      }
    });
    document.addEventListener("keydown", onKey);
    document.querySelectorAll("dialog").forEach(function (d) {
      d.addEventListener("click", function (ev) {
        if (ev.target === d) {
          d.close();
        }
      });
    });
    $("ssh-guard-modal").addEventListener("close", function () {
      state.pendingGuard = null;
    });
    $("confirm-modal").addEventListener("close", function () {
      state.pendingConfirm = null;
    });
    document.addEventListener("selectionchange", function () {
      const sel = window.getSelection();
      if (quiet.skipped && (!sel || sel.isCollapsed)) {
        quiet.skipped = false;
        renderQuietly();
      }
    });
    $("finding-query").addEventListener("input", function () {
      state.findingQuery = this.value;
      render();
    });

    const tip = function (ev) {
      const el = ev.target.closest("[data-tip]");
      if (el) {
        showTip(el);
      } else {
        hideTip();
      }
    };
    document.addEventListener("pointerover", tip);
    document.addEventListener("focusin", tip);
    window.addEventListener("scroll", hideTip, true);

    bindSelects();
    bindAuth();
    bindInspector();
    bindSearch();
    bindForms();
    bindCanvas();
  }

  // With the live feed up this is only a safety net; without it, it is the feed.
  function pollEvery() {
    if (stream.status === "live" && !state.syncError) {
      return 30000;
    }
    return state.model.inFlight.length ? 3000 : 8000;
  }

  function poll() {
    window.setTimeout(async function () {
      if (state.authed && !document.hidden && Date.now() - state.lastTry >= pollEvery()) {
        await sync();
      }
      poll();
    }, 1000);
  }

  function wakeStream() {
    if (state.authed && (stream.status === "retry" || stream.status === "polling")) {
      openStream();
    }
  }

  function start() {
    const fromHash = function () {
      setView(window.location.hash.slice(1), true);
    };
    state.token = (window.sessionStorage.getItem(TOKEN_KEY) || "").trim();
    state.model = buildModel();
    bind();
    fromHash();
    window.addEventListener("hashchange", fromHash);
    window.setInterval(tickAges, 1000);
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && state.authed) {
        sync();
        wakeStream();
      }
    });
    window.addEventListener("online", wakeStream);
    showGate(!state.token);
    if (state.token) {
      sync();
    }
    poll();
  }

  start();
})();
