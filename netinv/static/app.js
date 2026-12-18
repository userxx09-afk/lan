// NetInventory dashboard. Plain JS, no build step.
const $ = (s, el = document) => el.querySelector(s);
const esc = (v) => (v === null || v === undefined ? "" : String(v)).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const api = async (path, opts = {}) => {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (r.status === 401 && !path.startsWith("/api/auth/test")) { location.href = "/login"; throw new Error("Signed out"); }
  if (!r.ok) throw new Error(await r.text());
  return r.json();
};
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });
const fmtDate = (v) => (v ? String(v).slice(0, 16).replace("T", " ") : "");
const ago = (v) => {
  if (!v) return "";
  const d = (Date.now() - new Date(String(v).replace(" ", "T") + "Z")) / 86400000;
  return d < 1 ? "today" : d < 2 ? "1 day ago" : `${Math.floor(d)} days ago`;
};

// ------------------------------------------------------------ generic table
function table(el, rows, cols, opts = {}) {
  cols = cols || (rows[0] ? Object.keys(rows[0]) : []);
  let sortKey = opts.sort, dir = 1;
  const render = () => {
    const f = (opts.filterEl?.value || "").toLowerCase();
    let data = f ? rows.filter((r) => cols.some((c) => String(r[c] ?? "").toLowerCase().includes(f))) : rows.slice();
    if (sortKey) data.sort((a, b) => (a[sortKey] ?? "") > (b[sortKey] ?? "") ? dir : (a[sortKey] ?? "") < (b[sortKey] ?? "") ? -dir : 0);
    const head = cols.map((c) => `<th data-k="${c}">${esc(opts.labels?.[c] ?? c.replaceAll("_", " "))}${sortKey === c ? (dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("");
    const body = data.slice(0, 2000).map((r, i) => `<tr${opts.rowClick ? ` data-ri="${i}" class="clickrow" title="${esc(opts.rowTitle || "")}"` : ""}>${cols.map((c) => {
      const v = r[c];
      const cell = opts.cell?.[c] ? opts.cell[c](v, r) : esc(/(_seen|logon|_report|_patch|_boot|time|collected|polled|created)/.test(c) ? fmtDate(v) : v);
      return `<td class="${typeof v === "number" ? "num" : ""}">${cell}</td>`;
    }).join("")}</tr>`).join("");
    el.innerHTML = rows.length ? `<div class="tablewrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>
      <p class="muted">${data.length} row${data.length === 1 ? "" : "s"}${data.length > 2000 ? " (showing the first 2000: filter or sort to find the rest)" : ""}</p>` : `<p class="muted">No data yet.</p>`;
    el.querySelectorAll("th").forEach((th) => th.onclick = () => { dir = sortKey === th.dataset.k ? -dir : 1; sortKey = th.dataset.k; render(); });
    el.querySelectorAll("[data-host]").forEach((a) => a.onclick = () => openDevice(a.dataset.host));
    el.querySelectorAll("[data-user]").forEach((a) => a.onclick = () => openUser(a.dataset.user));
    if (opts.rowClick) el.querySelectorAll("tr[data-ri]").forEach((tr) => tr.onclick = (e) => {
      if (!e.target.closest("[data-host],[data-user],[data-swport],[data-ndscan],[data-webc]")) opts.rowClick(data[+tr.dataset.ri]);
    });
  };
  // debounced: re-rendering a few thousand rows on every keystroke makes typing lag
  if (opts.filterEl) { let h; opts.filterEl.oninput = () => { clearTimeout(h); h = setTimeout(render, rows.length > 500 ? 200 : 0); }; }
  render();
}
// ------------------------------------------------------------ switch ports
// A switch port, linked to its drawer (neighbour + every MAC learned there, tied to computers).
const portLink = (sw, swip, port, label) => (port && swip ? `<a class="link" data-swip="${esc(swip)}" data-swport="${esc(port)}">${esc(label ?? port)}</a>` : esc(label ?? port ?? ""));
const NB_KIND = { switch: ["switch", "mute"], router: ["router", "mute"], ap: ["access point", "mute"], phone: ["IP phone", "warn"],
  computer: ["computer", "good"], other: ["other", "mute"], unknown: ["device", "mute"], printer: ["printer", "mute"] };
const kindPill = (k) => (k && NB_KIND[k] ? `<span class="pill ${NB_KIND[k][1]}">${NB_KIND[k][0]}</span>` : "");
const PORT_TYPE = { uplink: ["uplink", "mute", "Leads to another switch, router or access point, or has too many MACs: its MACs are not plugged in here"],
  phone: ["phone", "warn", "An IP phone is the LLDP/CDP neighbour; the PC plugged into the phone is shown under computers"],
  access: ["access", "good", "Edge port: the MACs learned here are plugged in here"] };
const portType = (v) => (PORT_TYPE[v] ? `<span class="pill ${PORT_TYPE[v][1]}" title="${esc(PORT_TYPE[v][2])}">${PORT_TYPE[v][0]}</span>` : "");
const MAC_VIA = { inventory: "MAC from the PC's own inventory (agent or WinRM)", DHCP: "MAC from the PC's DHCP lease" };
const viaPill = (v) => (v ? `<span class="small muted" title="${esc(MAC_VIA[v] || "")}">via ${esc(v)}</span>` : "");
// LLDP/CDP neighbour: what it is, and a link to it when it is one of our computers or a switch we poll.
const neighborCell = (v, r) => {
  if (!v) return "";
  const name = r.neighbor_computer ? hostLink(r.neighbor_computer)
    : r.neighbor_switch_ip ? portLink(v, r.neighbor_switch_ip, r.neighbor_port, v) : esc(v);
  return `${kindPill(r.neighbor_kind)} ${name}${r.neighbor_port ? ` <span class="small muted">${esc(r.neighbor_port)}</span>` : ""}`;
};
// Port link state: green up, red down (enabled but nothing connected or switched off), grey disabled on the switch.
const PORT_STATUS = { up: ["up", "good", "Link is up"], down: ["down", "bad", "Enabled, but the link is down: nothing plugged in or the device is off"],
  disabled: ["disabled", "mute", "Shut down (administratively disabled) on the switch"] };
const portStatus = (v, r) => {
  const st = PORT_STATUS[v];
  if (!st) return "";
  const since = r.status_since && r.changed_since_boot !== false ? ` since ${fmtDate(r.status_since)}` : r.status_since ? " since the switch started" : "";
  return `<span class="pill ${st[1]}" title="${esc(st[2] + since)}">${st[0]}</span>`;
};
// When a down port last had a link: tells "just switched off" from "nothing here for a month".
const lastActive = (v, r) => {
  if (r.status === "up") return `<span class="muted">now</span>`;
  if (!r.status) return "";
  if (!v) {
    const boot = r.switch_uptime_s && r.last_polled ? agoUtc(new Date(utc(r.last_polled) - r.switch_uptime_s * 1000).toISOString()) : "";
    return `<span class="muted" title="Not up while NetInventory has been watching it, and down since the switch last started">${boot ? `not since switch restart (${boot})` : "never seen up"}</span>`;
  }
  const days = (Date.now() - utc(v)) / 86400000;
  const tag = days < 1 ? `<span class="pill warn" title="Had a link in the last 24 hours">recent</span> `
    : days >= 30 ? `<span class="pill mute" title="No link for 30 days or more">unused 30+ days</span> ` : "";
  return `${tag}${esc(fmtDate(v))} <span class="muted">${agoUtc(v)}</span>`;
};
// Maker of a network card, from the first half of its MAC: a short built-in list of the makers of things often found
// on access ports with no computer record (phones, printers, cameras, NAS, IoT, VMs). Random MACs are flagged.
const OUI = {};
Object.entries({
  VMware: "000c29 005056 000569", "Hyper-V VM": "00155d", VirtualBox: "080027", "QEMU/KVM VM": "525400",
  "Raspberry Pi": "b827eb dca632 e45f01 d83add 28cdc1", Ubiquiti: "24a43c 44d9e7 788a20 b4fbe4 f09fc2 fcecda 802aa8 dc9fdb",
  Polycom: "0004f2 64167f", Yealink: "001565 805ec0", Grandstream: "000b82", Snom: "000413", Mitel: "08000f",
  Brother: "008077 30055c 3c2af4", Xerox: "0000aa", Lexmark: "000400 0021b7", Canon: "000085", Kyocera: "00c0ee", Zebra: "00074d",
  Axis: "00408c accc8e b8a44f", Synology: "001132", QNAP: "245ebe 00089b", APC: "00c0b7", Sonos: "000e58",
  Espressif: "240ac4", Nest: "18b430", Meraki: "00180a", Aruba: "000b86 24dec6", Realtek: "00e04c",
  Dell: "001422 b8ac6f f8b156 1866da d4bed9 002170",
}).forEach(([vendor, list]) => list.split(" ").forEach((o) => (OUI[o] = vendor)));
const macVendor = (mac) => {
  const h = String(mac || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  if (h.length < 6) return "";
  return OUI[h.slice(0, 6)] || (parseInt(h[1], 16) & 2 ? "random MAC" : "");
};
const macCell = (v) => (v ? `${esc(v)}${macVendor(v) ? ` <span class="small muted">${esc(macVendor(v))}</span>` : ""}` : "");
// What is plugged into a port, best name first: the computer, else the name the device gave DHCP, else its IP, else its MAC.
const devLabel = (d) => d.hostname || d.phone || d.dhcp_name || d.ip || d.dhcp_ip || d.mac;
// Name first, then IP; the MAC only when neither is known (it stays in the hover text).
const devCell = (d) => {
  const vendor = macVendor(d.mac), ip = d.ip || d.dhcp_ip;
  const tip = [d.mac, vendor, ip].filter(Boolean).join(" · ");
  const name = d.hostname ? hostLink(d.hostname) : esc(d.phone || d.dhcp_name || "");
  const kind = d.device_kind && d.device_kind !== "computer" ? `${kindPill(d.device_kind)} ` : "";
  const parts = [name, ip ? (name ? `<span class="small muted">${esc(ip)}</span>` : esc(ip)) : ""].filter(Boolean);
  if (!parts.length) parts.push(`<code>${esc(d.mac)}</code>${vendor ? ` <span class="small muted">${esc(vendor)}</span>` : ""}`);
  return `<span title="${esc(tip)}">${kind}${parts.join(" ")}</span>`;
};
// phones first (the PC is usually plugged in behind it), then computers, then the rest
const DEV_ORDER = (d) => (d.device_kind && d.device_kind !== "computer" ? 0 : d.hostname ? 1 : 2);
const pluggedIn = (v, r) => {
  const devs = r._devs || [];
  if (r.port_type === "uplink") return devs.length ? `<span class="small muted">${devs.length} MACs (uplink)</span>` : "";
  const shown = devs.slice(0, 4).map(devCell).join("<br>");
  if (r._old) return `<span class="muted" title="Not learned at the last scan: this is the last thing seen on the port">${shown} <span class="small">last seen ${agoUtc(devs[0].last_seen)}</span></span>`;
  return devs.length > 4 ? `${shown}<br><span class="small muted">+${devs.length - 4} more</span>` : shown;
};
// Wi-Fi: how the PC is connected, and the access point it was last on (with that AP's switch port when we know it).
const WLC_KIND = { unifi: "UniFi", meraki: "Meraki", cisco: "Cisco WLC" };
function wifiRow(v, hist) {
  const last = (hist || [])[0];
  if (v.connection !== "wireless" && !last) return v.connection === "wired" ? kvRow("Connection", "wired") : "";
  const ap = last?.ap || v.wifi_ap || v.wifi_bssid;
  const where = last?.port ? ` · plugged into ${esc(last.switch_name)} ${portLink(last.switch_name, last.switch_ip, last.port)}` : "";
  const ssid = v.wifi_ssid || last?.ssid;
  const when = last?.last_seen || v.wifi_seen;
  return kvRow("Connection", `${v.connection === "wired" ? "wired now · " : ""}<span class="pill good">Wi-Fi</span>${ssid ? ` ${esc(ssid)}` : ""}${v.wifi_signal != null && v.connection === "wireless" ? ` <span class="muted">${esc(v.wifi_signal)}%</span>` : ""}`)
    + kvRow("Access point", ap ? `<b>${esc(ap)}</b>${where} ${when ? `<span class="muted">last seen ${fmtDate(when)} (${agoUtc(when)})</span>` : ""}`
      : `<span class="muted">not known (needs the BSSID from the PC or a wireless controller in Settings)</span>`);
}
const hostList = (v) => (v ? String(v).split(", ").map(hostLink).join(" ") : "");
async function openPort(swip, port) {
  let d;
  try { d = await api(`/api/switch-port?switch_ip=${encodeURIComponent(swip)}&port=${encodeURIComponent(port)}`); }
  catch { drawer(`<h2>${esc(port)}</h2><p class="muted">That port isn't in the inventory (the switch at ${esc(swip)} may not have been polled yet).</p>`); return; }
  const p = d.port;
  drawer(`<h2>${esc(p.switch_name || p.switch_ip)} · ${esc(p.port)} ${portType(p.port_type)}</h2>
    <div class="summary"><div class="panel">
      ${kvRow("Description", esc(p.alias))}${kvRow("Status", `${portStatus(p.status, p)}${p.status_since ? ` <span class="small muted">${p.changed_since_boot === false
        ? "since the switch started" : `since ${esc(fmtDate(p.status_since))}`}</span>` : ""}`)}${p.status && p.status !== "up" ? kvRow("Last active", lastActive(p.last_active, p)) : ""}${kvRow("Speed", p.speed_mbps ? `${p.speed_mbps} Mb/s` : "")}
      ${kvRow("VLAN", esc(p.vlan))}${kvRow("MACs learned", esc(p.mac_count))}
      ${kvRow("Neighbor (LLDP/CDP)", neighborCell(p.neighbor, p) + (p.neighbor_ip ? ` <span class="small muted">${esc(p.neighbor_ip)}</span>` : ""))}
      ${kvRow("Computers", hostList(p.computers))}
    </div></div>
    <p class="muted">${p.port_type === "uplink" ? "This port leads to more network, so the MACs below are not plugged in here: each computer is shown on the access port it was found on."
      : "Every MAC address the switch learned on this port. Computers are matched by MAC from their own inventory or their DHCP lease."}</p>
    <div id="pmacs"></div>`);
  $("#detail .panel").querySelectorAll("[data-host]").forEach((a) => a.onclick = () => openDevice(a.dataset.host));
  table($("#pmacs"), d.macs, ["mac", "hostname", "ip", "vlan", "device_kind", "now_on", "last_seen"], {
    labels: { device_kind: "is", now_on: "now on" },
    cell: { hostname: (v, r) => (v ? `${hostLink(v)} ${viaPill(r.matched_by)}` : r.dhcp_name ? `${esc(r.dhcp_name)} <span class="small muted">DHCP name</span>`
        : r.device_kind ? "" : `<span class="pill mute">unknown</span>`),
      ip: (v, r) => esc(v || r.dhcp_ip), mac: macCell, device_kind: kindPill } });
}
document.addEventListener("click", (e) => {
  const a = e.target.closest("[data-swport]");
  if (a) { e.preventDefault(); openPort(a.dataset.swip, a.dataset.swport); }
});

const hostLink = (v) => (v ? `<a class="link" data-host="${esc(v)}">${esc(v)}</a>` : `<span class="pill mute">unknown</span>`);
const logonType = (t) => ({ 0: "Kerberos (DC)", 2: "Interactive", 3: "Network", 10: "Remote desktop", 11: "Cached", 100: "NTLM (DC)" }[t] ?? esc(t));
const MATCHED_BY = { event: "named in the event", dhcp: "DHCP lease at the time", named: "another event from that IP named it",
  nic: "PC's current IP", arp: "router ARP table", dns: "DNS record of the PC", ptr: "reverse DNS" };
// Computer a logon came from: linked when it is in the Computers list, plain text when only DNS knew it.
const logonHost = (v, r) => (!v ? `<span class="pill mute">unknown</span>` : `<span title="${esc(MATCHED_BY[r.matched_by] || "")}">${r.in_inventory ? hostLink(v)
  : `${esc(v)} <span class="small muted">not in inventory</span>`}</span>`);
const dcCell = (v, r) => (v ? esc(v) : `<span class="small muted">${esc(r.source && r.source.startsWith("local:") ? "PC's own log" : r.source || "")}</span>`);
const userLink = (v) => (v ? `<a class="link" data-user="${esc(v)}">${esc(v)}</a>` : "");
// "Jane Doe (gr131211)", the name from AD, linked to the user page; just the user ID when AD has no name.
const userNameLink = (v, name) => (!v ? "" : name ? `<a class="link" data-user="${esc(v)}">${esc(name)} <span class="muted">(${esc(v)})</span></a>` : userLink(v));
const diskPill = (v) => (v === null || v === undefined ? "" : `<span class="pill ${v < 10 ? "bad" : v < 20 ? "warn" : "good"}">${v}%</span>`);

// ------------------------------------------------------------ tabs
const loaders = {};
document.querySelectorAll("#tabs button").forEach((b) => b.onclick = () => showTab(b.dataset.tab));
function showTab(name) {
  if (name === "settings" && me && !me.admin) name = "overview";
  if (/^#(asset|user)\//.test(location.hash)) history.pushState(null, "", location.pathname);
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === name));
  loaders[name]?.();
  try { sessionStorage.setItem("tab", name); } catch {}
}

// ------------------------------------------------------------ dashboard: KPIs + alerts grouped by priority
const SEV = [["high", "High priority"], ["important", "Important"], ["info", "Informational"]];
let alertCache = [];
loaders.overview = async () => {
  const [s, al] = await Promise.all([api("/api/summary"), api("/api/alerts")]);
  const c = s.counts;
  const KPI = [["Computers", c.pcs, "pcs"], ["Inventoried", c.inventoried, "inv"], ["Not inventoried yet", c.not_inventoried, "noinv"],
    ["Mapped to a switch port", c.mapped_to_port, "port"], ["Users seen", c.users, "users"], ["Domain controllers", c.domain_controllers, "dcs"],
    ["Network devices", c.network_devices, "net"], ["Printers", c.printers, "printers", c.printers_attention]];
  $("#kpis").innerHTML = KPI.map(([l, v, k, att]) => `<div class="kpi" data-go="${k}" title="Show them"><div class="v">${v ?? 0}</div><div class="l">${l}${att ? ` <span class="pill bad" title="Printers with an error, needing service or low on toner">${att} need attention</span>` : ""}</div><div class="go">View list ›</div></div>`).join("");
  $("#kpis").querySelectorAll("[data-go]").forEach((el) => el.onclick = () => ({
    pcs: () => showComputers([{ field: "source", op: "eq", value: "computer" }], "Computers"),
    inv: () => showComputers([{ field: "inventory_last_collected", op: "not_empty" }], "Inventoried computers"),
    noinv: () => showComputers([{ field: "inventory_last_collected", op: "empty" }], "Not inventoried yet"),
    port: () => showComputers([{ field: "switch_name", op: "not_empty" }], "Mapped to a switch port"),
    users: () => { $("#ustate").value = ""; showTab("users"); },
    dcs: () => showTab("dcs"), net: () => showTab("network"),
    printers: () => { prView.only = c.printers_attention ? "attention" : ""; showTab("network"); },
  })[el.dataset.go]());
  alertCache = al;
  renderAlerts();
  const max = Math.max(1, ...s.os_breakdown.map((r) => r.n));
  $("#osbreak").innerHTML = s.os_breakdown.map((r, i) => `<div class="bar" data-os="${i}" title="Show the ${r.n} computer${r.n === 1 ? "" : "s"} with ${esc(r.os)} ${esc(r.version)}"><div class="name">${esc(r.os.replace("Microsoft ", ""))} ${esc(r.version)}</div>
    <div class="track"><div class="fill" style="width:${(r.n / max) * 100}%"></div></div><div class="c">${r.n}</div></div>`).join("");
  $("#osbreak").querySelectorAll("[data-os]").forEach((el) => el.onclick = () => {
    const r = s.os_breakdown[+el.dataset.os];
    showComputers([r.os === "Unknown" ? { field: "os", op: "empty" } : { field: "os", op: "eq", value: r.os },
      r.version ? { field: "os_display_version", op: "eq", value: r.version } : { field: "os_display_version", op: "empty" }],
      `${r.os.replace("Microsoft ", "")} ${r.version}`.trim());
  });
  table($("#runs"), s.runs, ["collector", "started", "ok", "message"], {
    cell: { ok: (v, r) => { const sk = v === false && /^Skipped/.test(r.message || ""); return `<span class="pill ${sk ? "warn" : v ? "good" : v === false ? "bad" : "mute"}">${sk ? "skipped" : v ? "ok" : v === false ? "failed" : "running"}</span>`; }, started: fmtDate } });
};
function renderAlerts() {
  const hide = $("#hidezero").checked;
  const total = alertCache.reduce((n, a) => n + (a.count || 0), 0);
  $("#alertnote").textContent = `${alertCache.filter((a) => a.count).length} of ${alertCache.length} checks have results`;
  $("#alerts").innerHTML = SEV.map(([sev, label]) => {
    const list = alertCache.filter((a) => a.severity === sev && (!hide || a.count || a.error));
    const n = alertCache.filter((a) => a.severity === sev).reduce((t, a) => t + (a.count || 0), 0);
    return `<div class="agroup ${sev}"><div class="gh"><span>${label}</span><span class="muted">${n}</span></div>
      ${list.map((a) => `<div class="arow ${a.error ? "err" : ""}" data-alert="${a.id}" title="${esc(a.error || "")}">
        <span>${esc(a.title)}</span><span class="c ${a.count ? "n" : "z"}">${a.error ? "!" : a.count}</span></div>`).join("")
        || `<div class="arow"><span class="muted">Nothing to report.</span></div>`}</div>`;
  }).join("");
  document.querySelectorAll("[data-alert]").forEach((el) => el.onclick = () => openAlert(el.dataset.alert));
  return total;
}
$("#hidezero").onchange = renderAlerts;
const LINKS = { hostname: hostLink, username: userLink, last_user: userLink };
async function openAlert(id) {
  const a = await api(`/api/alerts/${id}`);
  drawer(`<h2>${esc(a.title)}</h2><div class="libbar"><span class="pill ${a.severity === "high" ? "bad" : a.severity === "important" ? "warn" : "mute"}">${esc(SEV.find((s) => s[0] === a.severity)[1])}</span>
    <span class="muted">${a.rows.length} result${a.rows.length === 1 ? "" : "s"}</span><span style="margin-left:auto"></span>${exportLinks(`/api/alerts/${id}/export`)}</div><div id="altable"></div>`);
  table($("#altable"), a.rows, a.columns, { cell: LINKS });
  const hosts = [...new Set(a.rows.map((r) => r.hostname).filter(Boolean))];
  if (hosts.length) {
    $("#altable").insertAdjacentHTML("beforebegin", `<p><button class="ghost" id="alhosts">Open these ${hosts.length} computer${hosts.length === 1 ? "" : "s"} in the Devices list</button>
      <span class="muted small">to select them all and rescan, wake, update or export them</span></p>`);
    $("#alhosts").onclick = () => { $("#drawer").hidden = true; showComputers([{ field: "hostname", op: "in", value: hosts }], a.title); };
  }
  $("#altable").querySelectorAll("[data-host]").forEach((x) => x.onclick = () => { $("#drawer").hidden = true; openDevice(x.dataset.host); });
  if (a.rows.length && jiraOn) {
    $("#altable").insertAdjacentHTML("beforebegin", `<p><button class="ghost" id="aljira">Create Jira issue for this alert</button></p>`);
    $("#aljira").onclick = () => jiraDialog("alert", id);
  }
}
const exportLinks = (base) => ["xlsx", "csv", "xml"].map((f) => `<a class="link small" href="${base}/${f}" download>${{ xlsx: "Excel", csv: "CSV", xml: "XML" }[f]}</a>`).join(" · ");
document.querySelectorAll("[data-collect]").forEach((b) => b.onclick = async () => {
  await post(`/api/collect/${b.dataset.collect}`, {}); setTimeout(pollStatus, 500);
});

// ------------------------------------------------------------ asset grid (server-side paging + per-column filters)
// Columns the Devices list shows by default. Each user can add and remove columns (Columns… button);
// the choice is saved on the server per signed-in user, so it follows them to any PC.
const DEFAULT_COLS = ["hostname", "device_type", "uptime", "os", "os_display_version", "last_user", "model", "manufacturer", "ip", "mac",
  "switch_name", "switch_port", "ou", "groups", "state", "min_disk_pct_free", "pending_updates", "first_seen", "last_seen",
  "inventory_last_collected", "agent_status"];
const COL_LABELS = {
  hostname: "Name", uptime: "Uptime", os: "OS", os_display_version: "Version", last_user: "Last user", model: "Model",
  manufacturer: "Manufacturer", ip: "IP address", mac: "MAC address", switch_name: "Switch", switch_port: "Port", ou: "OU",
  groups: "Groups", state: "State", min_disk_pct_free: "Disk free", pending_updates: "Updates", first_seen: "First seen",
  last_seen: "Last seen", inventory_last_collected: "Last scan", agent_status: "Agent", domain: "Domain", fqdn: "FQDN",
  os_build: "OS build", serial: "Serial number", cpu: "CPU", ram_gb: "RAM (GB)", gpu: "GPU", ad_enabled: "AD enabled",
  ad_last_logon: "AD last logon", ad_created: "AD created", ad_dn: "AD distinguished name", current_user: "Signed-in user",
  last_user_logon: "Last user logon", last_boot: "Last boot", pending_reboot: "Reboot pending", last_patch_installed: "Last patch",
  c_free_gb: "C: free (GB)", min_disk_free_gb: "Least disk free (GB)", software_count: "Apps", vlan: "VLAN",
  port_last_seen: "Port last seen", asset_location: "Asset location", purchase_date: "Purchased", warranty_end: "Warranty ends",
  logon_events: "Logon events", role: "Role", av_name: "Antivirus", av_enabled: "AV on", av_up_to_date: "AV up to date",
  scan_error_kind: "Scan error", scan_error: "Scan error detail", scan_error_time: "Scan error time",
  last_user_name: "Last user name", ad_description: "AD description", ad_location: "AD location", online: "Online", agent_version: "Agent version",
  agent_last_seen: "Agent last report", disks_unhealthy: "Unhealthy disks", ip_source: "IP from",
  connection: "Connection", wifi_ssid: "Wi-Fi network", wifi_ap: "Access point", wifi_seen: "Wi-Fi last seen", wifi_signal: "Wi-Fi signal %", wifi_bssid: "BSSID",
  intune_compliance: "Intune compliance", intune_last_sync: "Intune last sync", intune_user: "Intune primary user",
  intune_ownership: "Intune ownership", intune_os_version: "Intune OS version", intune_encrypted: "Intune encrypted",
  device_type: "Type", source: "Found by", entra_join: "Entra join", entra_last_sign_in: "Entra last sign-in", stale: "Stale",
};
// Device types in the Devices list (same keys as the server's device_type column).
const DEVICE_TYPES = { computer: "Computer", server: "Server", phone: "Phone", tablet: "Tablet", printer: "Printer", network: "Network device",
  voip_phone: "IP phone", camera: "Camera", medical: "Medical device", av: "AV device", ups: "UPS", iot: "IoT device", vm: "Virtual machine", other: "Other" };
const SOURCE_LABEL = { computer: "AD / scan", intune: "Intune", entra: "Entra ID", network: "Network scan", mac: "MAC lookup" };
const HIDDEN_COLS = new Set(["online_checked", "online_changed", "online_via", "agent_note", "source_ref"]);   // shown via the status dot / tooltips
const BOOL_COLS = new Set(["ad_enabled", "pending_reboot", "av_enabled", "av_up_to_date", "online", "intune_encrypted"]);
const colLabel = (c) => COL_LABELS[c] || c.replace(/_/g, " ").replace(/^./, (x) => x.toUpperCase());
let GRID_COLS = DEFAULT_COLS.map((c) => [c, colLabel(c)]);
let gridColsLoaded = null;
async function loadGridCols() {
  try {
    const p = await api("/api/prefs/computers");
    if (Array.isArray(p.columns) && p.columns.length) setGridCols(!p.v && !p.columns.includes("device_type") ? [p.columns[0], "device_type", ...p.columns.slice(1)] : p.columns);
  } catch {}
}
function setGridCols(cols) {
  cols = cols.filter((c, i) => c !== "hostname" && cols.indexOf(c) === i);
  GRID_COLS = ["hostname", ...cols].map((c) => [c, colLabel(c)]);
  const keep = new Set(GRID_COLS.map((c) => c[0]));
  Object.keys(grid.filters).forEach((k) => { if (!keep.has(k)) delete grid.filters[k]; });
  if (!keep.has(grid.sort)) { grid.sort = "hostname"; grid.desc = false; }
  $("#gridhead").innerHTML = "";
}
const grid = { page: 0, size: 100, sort: "hostname", desc: false, filters: {}, preset: [], domain: "", type: "", stale: false, selected: new Set(), total: 0, rows: [] };
// Drill-down from the dashboard: open the Computers list narrowed to what was clicked. Each preset is a filter
// ({field, op, value}) with a label shown as a removable chip.
function showComputers(preset = [], title = "") {
  grid.preset = preset.map((p) => ({ ...p, title })); grid.filters = {}; grid.domain = ""; grid.type = ""; grid.page = 0;
  if ($("#domainsel")) $("#domainsel").value = "";
  if ($("#typesel")) $("#typesel").value = "";
  document.querySelectorAll("#gridhead [data-f]").forEach((i) => (i.value = ""));
  showTab("computers");
}
function renderPresets() {
  const el = $("#presets");
  const titles = [...new Set(grid.preset.map((p) => p.title || p.label))];
  el.hidden = !grid.preset.length;
  el.innerHTML = grid.preset.length ? `<span class="muted">Showing</span><span class="chip">${esc(titles.join(", "))} <a title="Show all devices" id="clearpreset">×</a></span>` : "";
  if (grid.preset.length) $("#clearpreset").onclick = () => { grid.preset = []; grid.page = 0; loaders.computers(); };
}
const gridSpec = (extra = {}) => ({
  dataset: "v_all_devices", fields: [...new Set([...GRID_COLS.map((c) => c[0]), "device_type", "source", "source_ref", "uptime", "last_boot", "last_user_name", "online", "online_checked", "online_changed", "online_via", "agent_status", "agent_last_seen", "agent_version", "agent_note"])],
  filters: [...Object.entries(grid.filters).filter(([, v]) => v.trim()).map(([field, value]) => ({ field, op: "contains", value: value.trim() })),
    ...(grid.domain ? [{ field: "domain", op: "eq", value: grid.domain }] : []),
    ...(grid.type ? [{ field: "device_type", op: "eq", value: grid.type }] : []),
    ...(grid.stale ? [] : [{ field: "stale", op: "eq", value: "No" }]),
    // drill-downs from the dashboard and reports count computers: keep the list to the same rows
    ...(grid.preset.length && !grid.preset.some((p) => p.field === "source") ? [{ field: "source", op: "eq", value: "computer" }] : []),
    ...grid.preset.map(({ field, op, value }) => ({ field, op, value }))],
  sort: grid.sort, desc: grid.desc, ...extra,
});
let gridTimer;
loaders.computers = async () => {
  if (!gridColsLoaded) gridColsLoaded = loadGridCols();
  await gridColsLoaded;
  loadDomains(); loadTypes();
  if (!$("#gridhead").innerHTML) buildGridHead();
  renderPresets();
  const r = await post("/api/query", gridSpec({ limit: grid.size, offset: grid.page * grid.size, count: true }));
  grid.rows = r.rows; grid.total = r.total;
  const from = r.total ? grid.page * grid.size + 1 : 0, to = Math.min(r.total, (grid.page + 1) * grid.size);
  $("#pageinfo").textContent = `${from}–${to} of ${r.total}`;
  $("#prev").disabled = grid.page === 0; $("#next").disabled = to >= r.total;
  $("#selinfo").textContent = grid.selected.size ? `${grid.selected.size} selected` : "";
  $("#gridbody").innerHTML = r.rows.map((row) => `<tr class="${grid.selected.has(row.hostname) && row.source === "computer" ? "sel" : ""}">
    <td class="chk">${row.source === "computer" ? `<input type="checkbox" data-sel="${esc(row.hostname)}" ${grid.selected.has(row.hostname) ? "checked" : ""}>` : ""}</td>
    ${GRID_COLS.map(([c]) => `<td class="${typeof row[c] === "number" ? "num" : ""}">${gridCell(c, row[c], row)}</td>`).join("")}</tr>`).join("")
    || `<tr><td colspan="${GRID_COLS.length + 1}" class="muted">No devices match these filters.</td></tr>`;
  $("#gridbody").querySelectorAll("[data-sel]").forEach((cb) => cb.onchange = () => {
    cb.checked ? grid.selected.add(cb.dataset.sel) : grid.selected.delete(cb.dataset.sel);
    cb.closest("tr").classList.toggle("sel", cb.checked);
    $("#selinfo").textContent = grid.selected.size ? `${grid.selected.size} selected` : "";
  });
  $("#gridbody").querySelectorAll("[data-host]").forEach((a) => a.onclick = () => openDevice(a.dataset.host));
  $("#gridbody").querySelectorAll("[data-src]").forEach((a) => a.onclick = () => openOtherDevice(a.dataset.src, a.dataset.ref));
  $("#gridbody").querySelectorAll("[data-user]").forEach((a) => a.onclick = () => openUser(a.dataset.user));
  const pcs = r.rows.filter((x) => x.source === "computer");
  $("#selall").checked = pcs.length > 0 && pcs.every((x) => grid.selected.has(x.hostname));
};
function gridCell(c, v, row) {
  if (c === "hostname" && row.source && row.source !== "computer")
    return `<span class="dot" title="${esc(SOURCE_LABEL[row.source] || row.source)}: no live status"></span> <a class="link" data-src="${esc(row.source)}" data-ref="${esc(row.source_ref)}">${esc(v)}</a>`;
  if (c === "hostname") return `${statusDot(row)} ${hostLink(v)}`;
  if (c === "device_type") return esc(DEVICE_TYPES[v] || v);
  if (c === "source") return esc(SOURCE_LABEL[v] || v);
  if (c === "stale") return v === "Yes" ? `<span class="pill warn" title="No sign-in or sync for ${90} days">stale</span>` : "";
  if (c === "intune_compliance") return v ? intunePill(v) : "";
  if (c === "last_user") return userNameLink(v, row.last_user_name);
  if (c === "uptime") return uptimeCell(row);
  if (c === "min_disk_pct_free") return diskPill(v);
  if (c === "pending_updates") return v ? `<span class="pill warn">${v}</span>` : v === 0 ? `<span class="pill good">0</span>` : "";
  if (c === "os") return esc((v || "").replace("Microsoft ", ""));
  if (c === "agent_status") return agentPill(row);
  if (c === "ou") return `<span title="${esc(v)}">${esc((v || "").split(",")[0].replace("OU=", ""))}</span>`;
  if (/seen|collected|_time$|_logon$|created|last_boot|_date$|warranty_end|patch_installed/.test(c)) return esc(fmtDate(v));
  if (BOOL_COLS.has(c)) return v == null ? "" : v ? "Yes" : "No";
  return esc(v);
}
// Agent column: active (and still reporting), silent (active but no heartbeat for an hour), installing, pending, failed.
function agentPill(row) {
  const st = row.agent_status;
  if (!st) return "";
  const seen = row.agent_last_seen ? `last report ${agoUtc(row.agent_last_seen)}` : "";
  if (st === "active") {
    const quiet = row.agent_last_seen && Date.now() - utc(row.agent_last_seen) > 3600e3;
    return `<span class="pill ${quiet ? "warn" : "good"}" title="${esc(`Agent ${row.agent_version || ""}, ${seen}`)}">${quiet ? "silent" : "active"}</span>`;
  }
  const note = row.agent_note ? `: ${row.agent_note}` : "";
  const map = { installing: ["", "installing", `Being installed on the PC now${note}`],
    waiting: ["warn", "waiting for PC", `Push queued; the PC isn't reachable over WinRM yet${note}. See Software > Deployments.`],
    pending: ["warn", "needs approval", `The agent enrolled and waits for approval in Settings > Agent${note}`],
    failed: ["bad", "push failed", `The last push failed${note}`],
    revoked: ["", "removed", "Revoked or removed"] };
  const [cls, label, tip] = map[st] || ["", st, ""];
  return `<span class="pill ${cls}" title="${esc(tip)}">${label}</span>`;
}
// Live status: green = answered the last reachability check (or a scan/agent report), red = didn't, orange = not checked yet.
const utc = (v) => v ? new Date(String(v).replace(" ", "T") + (/[zZ]|[+-]\d\d:?\d\d$/.test(v) ? "" : "Z")) : null;
const agoUtc = (v) => { const t = utc(v); if (!t) return ""; const s = Math.max(0, (Date.now() - t) / 1000);
  return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 172800 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`; };
const VIA = { ping: "answered ping", tcp: "answered on TCP", winrm: "scanned over WinRM", scan: "recently scanned", agent: "agent heartbeat", dns: "name not found in DNS" };
function statusDot(row) {
  if (row.online == null) return `<span class="dot warn" title="Not checked yet"></span>`;
  const since = row.online_changed ? ` since ${fmtDate(utcLocal(row.online_changed))}` : "";
  const t = row.online ? `Online${since} (${VIA[row.online_via] || "reachable"}, checked ${agoUtc(row.online_checked)})`
    : `Offline${since}${row.online_via === "dns" ? " (name not found in DNS)" : ""}, checked ${agoUtc(row.online_checked)}`;
  return `<span class="dot ${row.online ? "good live" : "bad"}" title="${esc(t)}"></span>`;
}
const utcLocal = (v) => { const t = utc(v); return t ? new Date(t - t.getTimezoneOffset() * 60000).toISOString() : v; };
const span = (sec) => sec < 3600 ? `${Math.max(1, Math.round(sec / 60))} min` : sec < 172800 ? `${Math.floor(sec / 3600)} h ${Math.floor(sec % 3600 / 60)} min` : `${Math.floor(sec / 86400)} days ${Math.floor(sec % 86400 / 3600)} h`;
const isOff = (r) => r.online != null && !r.online;     // SQLite sends 0/1, PostgreSQL true/false
function uptimeCell(row) {
  if (isOff(row)) return `<span class="muted" title="Last boot ${esc(fmtDate(row.uptime))}">offline</span>`;
  const b = utc(row.uptime || row.last_boot);
  if (!b) return "";
  const sec = (Date.now() - b) / 1000;
  return `<span class="${sec > 30 * 86400 ? "pill warn" : ""}" title="Booted ${esc(fmtDate(row.uptime || row.last_boot))} UTC">${span(sec)}</span>`;
}
function buildGridHead() {
  $("#gridhead").innerHTML = `<tr><th class="chk"><input type="checkbox" id="selall" title="Select page"></th>${GRID_COLS.map(([c, l]) =>
    `<th data-k="${c}">${l}<span class="arrow"></span></th>`).join("")}</tr>
    <tr class="filters"><th></th>${GRID_COLS.map(([c]) => `<th><input data-f="${c}" placeholder="Filter"></th>`).join("")}</tr>`;
  $("#gridhead").querySelectorAll("th[data-k]").forEach((th) => th.onclick = () => {
    grid.desc = grid.sort === th.dataset.k ? !grid.desc : false; grid.sort = th.dataset.k; grid.page = 0; markSort(); loaders.computers();
  });
  $("#gridhead").querySelectorAll("[data-f]").forEach((inp) => inp.oninput = () => {
    grid.filters[inp.dataset.f] = inp.value; grid.page = 0;
    clearTimeout(gridTimer); gridTimer = setTimeout(loaders.computers, 300);
  });
  $("#selall").onchange = (e) => { grid.rows.filter((r) => r.source === "computer").forEach((r) => e.target.checked ? grid.selected.add(r.hostname) : grid.selected.delete(r.hostname)); loaders.computers(); };
  markSort();
}
function markSort() { $("#gridhead").querySelectorAll("th[data-k]").forEach((th) => th.querySelector(".arrow").textContent = th.dataset.k === grid.sort ? (grid.desc ? " ▼" : " ▲") : ""); }
$("#prev").onclick = () => { grid.page--; loaders.computers(); };
$("#next").onclick = () => { grid.page++; loaders.computers(); };
$("#pagesize").onchange = (e) => { grid.size = +e.target.value; grid.page = 0; loaders.computers(); };
$("#clearfilters").onclick = () => { grid.filters = {}; grid.preset = []; grid.domain = ""; grid.type = ""; $("#domainsel").value = ""; $("#typesel").value = ""; $("#gridhead").querySelectorAll("[data-f]").forEach((i) => (i.value = "")); grid.page = 0; loaders.computers(); };
$("#clearsel").onclick = () => { grid.selected.clear(); loaders.computers(); };

// Domain filter: the AD/DNS domains the computers are in (refreshed each time the list loads).
async function loadDomains() {
  let ds; try { ds = await api("/api/domains"); } catch { return; }
  const sel = $("#domainsel");
  if (grid.domain && !ds.some((d) => d.domain === grid.domain)) ds.push({ domain: grid.domain, computers: 0 });
  sel.innerHTML = `<option value="">All domains</option>` + ds.map((d) => `<option value="${esc(d.domain)}">${esc(d.domain)} (${d.computers})</option>`).join("");
  sel.value = grid.domain;
  $("#domainwrap").hidden = !ds.length;
}
$("#domainsel").onchange = (e) => { grid.domain = e.target.value; grid.page = 0; loaders.computers(); };

// Type filter: computers, servers, phones, tablets, printers, network gear... with how many of each.
async function loadTypes() {
  let ts; try { ts = await api(`/api/device-types?stale=${grid.stale ? 1 : 0}`); } catch { return; }
  const order = Object.keys(DEVICE_TYPES);
  ts.sort((a, b) => (order.indexOf(a.type) + 1 || 99) - (order.indexOf(b.type) + 1 || 99));
  if (grid.type && !ts.some((t) => t.type === grid.type)) ts.push({ type: grid.type, count: 0 });
  const sel = $("#typesel");
  sel.innerHTML = `<option value="">All types</option>` + ts.map((t) => `<option value="${esc(t.type)}">${esc(DEVICE_TYPES[t.type] || t.type)} (${t.count})</option>`).join("");
  sel.value = grid.type;
}
$("#typesel").onchange = (e) => { grid.type = e.target.value; grid.page = 0; loaders.computers(); };
$("#stalechk").onchange = (e) => { grid.stale = e.target.checked; grid.page = 0; loaders.computers(); };

// A device that isn't one of the computers: its Intune, Entra ID or network record.
async function openOtherDevice(src, ref) {
  try {
    if (src === "intune") {
      const i = await api(`/api/intune/device/${encodeURIComponent(ref)}`);
      drawer(`<h2>${esc(i.name || i.serial || "Intune device")} <span class="pill mute">Intune</span> ${intunePill(i.compliance)}</h2>
        <p class="muted small">From Microsoft Intune. No computer here has the same serial number, name or MAC address.</p><div id="odbody"></div>
        ${i.entra.length ? `<h3>Entra ID</h3><div id="odentra"></div>` : ""}`);
      intuneTab($("#odbody"), i);
      if (i.entra.length) table($("#odentra"), i.entra, ["name", "join", "os", "os_version", "managed", "compliant", "enabled", "last_sign_in"],
        { labels: { join: "join type", last_sign_in: "last sign-in" }, cell: { last_sign_in: (v) => esc(fmtDate(utcLocal(v))), managed: yn, compliant: yn, enabled: yn } });
    } else if (src === "entra") {
      const e = await api(`/api/entra/device/${encodeURIComponent(ref)}`);
      drawer(`<h2>${esc(e.name || "Entra ID device")} <span class="pill mute">Entra ID</span></h2>
        <p class="muted small">A device object in Microsoft Entra ID that isn't enrolled in Intune and matches no computer here.
        Registered devices are usually personal phones and PCs that signed in to Microsoft 365; Entra Admin center counts these as unmanaged.</p>
        <div class="summary"><div class="panel">
          ${kvRow("Join type", esc(e.join))}${kvRow("OS", `${esc(e.os || "")} ${esc(e.os_version || "")}`)}
          ${kvRow("Manufacturer", esc(e.manufacturer))}${kvRow("Model", esc(e.model))}
          ${kvRow("Managed (MDM)", yn(e.managed))}${kvRow("Compliant", yn(e.compliant))}${kvRow("Enabled", yn(e.enabled))}
          ${kvRow("Last sign-in", e.last_sign_in ? `${fmtDate(utcLocal(e.last_sign_in))} <span class="muted">${agoUtc(e.last_sign_in)}</span>` : "never")}
          ${kvRow("Registered", fmtDate(utcLocal(e.registered)))}${kvRow("Profile", esc(e.profile_type))}
          ${kvRow("Entra device ID", `<span class="small">${esc(e.entra_device_id)}</span>`)}${kvRow("Object ID", `<span class="small">${esc(e.object_id)}</span>`)}
        </div></div>`);
    } else if (src === "mac") {
      const d = await api("/api/macdevices");
      const r = d.rows.find((x) => x.mac === ref);
      if (!r) { toast("Not seen any more", true); return; }
      drawer(`<h2>${esc(r.hostname || r.ip || r.mac)} ${mdType(r.type, r)}</h2>
        <p class="muted small">Seen on the network (${esc(r.sources || "")}); not one of the computers. Its maker comes from the IEEE MAC registry.</p>
        <div class="summary"><div class="panel">
          ${kvRow("Likely type", `${mdType(r.type, r)}`)}${kvRow("Why", esc(r.why))}
          ${kvRow("Maker", esc(r.maker))}${kvRow("Registered to (IEEE)", esc(r.oui_org || (r.random_mac ? "nobody: randomised MAC" : "")))}
          ${kvRow("MAC address", `<code>${esc(r.mac)}</code>`)}${kvRow("IP address", r.ip ? `<a class="link" href="http://${esc(r.ip)}/" target="_blank" rel="noopener">${esc(r.ip)}</a>` : "")}
          ${kvRow("Switch port", r.switch_port ? portLink(r.switch_name, r.switch_ip, r.switch_port, `${r.switch_name || ""} ${r.switch_port}`) : "")}
          ${kvRow("Printer check", esc(r.probe_result ? `${r.probe_result} (${fmtDate(r.probed)})` : ""))}
          ${kvRow("First seen", esc(fmtDate(r.first_seen)))}${kvRow("Last seen", esc(fmtDate(r.last_seen)))}
        </div></div>
        ${r.ip ? `<p><button class="ghost small" id="odprcheck">Look for a printer at ${esc(r.ip)}</button></p><h3>Web console</h3><div id="odweb"></div>` : ""}`);
      if (r.ip) { $("#odprcheck").onclick = () => prFindAt(r.ip); webConsole($("#odweb"), r.ip); }
    } else if (src === "network") {
      const pr = await post("/api/query", { dataset: "v_printers", filters: [{ field: "ip", op: "eq", value: ref }], limit: 1 });
      if (pr.rows.length) return openPrinter(pr.rows[0]);
      // open the Network tab on this device's switch ports (the tab keeps the switch picked when it reloads)
      const sel = $("#spswitch");
      if (![...sel.options].some((o) => o.value === ref)) sel.add(new Option(ref, ref));
      sel.value = ref;
      showTab("network");
    }
  } catch (er) { toast(errText(er), true); }
}
const yn = (v) => (v == null ? "" : v ? "Yes" : "No");

// Column picker: add, remove and reorder the Computers list's columns, saved for the signed-in user.
$("#colpick").onclick = async () => {
  let all;
  try { all = (await api("/api/datasets")).find((d) => d.name === "v_all_devices").columns; } catch (e) { return toast(errText(e), true); }
  all = all.filter((c) => !HIDDEN_COLS.has(c) && c !== "id" && c !== "device_id");
  let chosen = GRID_COLS.map((c) => c[0]).filter((c) => c !== "hostname");
  const m = Object.assign(document.createElement("div"), { className: "modal" });
  m.innerHTML = `<form class="box wide colpicker"><h3>Columns in the Devices list</h3>
    <p class="muted small">Name is always shown first. Saved for your sign-in, on any PC.</p>
    <ol id="cpchosen"></ol>
    <label>Add a column <select id="cpadd"></select></label>
    <div class="row"><button type="button" class="ghost" id="cpreset">Reset to default</button><span style="flex:1"></span>
      <button type="submit">Save</button><button type="button" class="ghost" id="cpcancel">Cancel</button></div></form>`;
  document.body.appendChild(m);
  const draw = () => {
    $("#cpchosen", m).innerHTML = `<li class="fixed"><span>Name</span></li>` + chosen.map((c, i) => `<li><span>${esc(colLabel(c))}</span>
      <a class="link" data-up="${i}" title="Move up" ${i ? "" : "hidden"}>↑</a><a class="link" data-down="${i}" title="Move down" ${i < chosen.length - 1 ? "" : "hidden"}>↓</a>
      <a class="link" data-rm="${i}" title="Remove column">✕</a></li>`).join("");
    const rest = all.filter((c) => c !== "hostname" && !chosen.includes(c)).sort((a, b) => colLabel(a).localeCompare(colLabel(b)));
    $("#cpadd", m).innerHTML = `<option value="">Pick a field…</option>` + rest.map((c) => `<option value="${esc(c)}">${esc(colLabel(c))}</option>`).join("");
    m.querySelectorAll("[data-up]").forEach((a) => a.onclick = () => { const i = +a.dataset.up; [chosen[i - 1], chosen[i]] = [chosen[i], chosen[i - 1]]; draw(); });
    m.querySelectorAll("[data-down]").forEach((a) => a.onclick = () => { const i = +a.dataset.down; [chosen[i + 1], chosen[i]] = [chosen[i], chosen[i + 1]]; draw(); });
    m.querySelectorAll("[data-rm]").forEach((a) => a.onclick = () => { chosen.splice(+a.dataset.rm, 1); draw(); });
  };
  $("#cpadd", m).onchange = (e) => { if (e.target.value) { chosen.push(e.target.value); draw(); } };
  $("#cpreset", m).onclick = () => { chosen = DEFAULT_COLS.filter((c) => c !== "hostname"); draw(); };
  $("#cpcancel", m).onclick = () => m.remove();
  m.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    const same = chosen.join() === DEFAULT_COLS.slice(1).join();
    try { await api("/api/prefs/computers", { method: "PUT", body: JSON.stringify(same ? {} : { columns: ["hostname", ...chosen], v: 2 }) }); }
    catch (err) { return toast(errText(err), true); }
    m.remove(); setGridCols(["hostname", ...chosen]); grid.page = 0; loaders.computers(); toast("Columns saved");
  };
  draw();
};

async function download(path, spec) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(spec) });
  if (r.status === 401) { location.href = "/login"; return; }
  if (!r.ok) return toast(await r.text(), true);
  const name = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || "export";
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(await r.blob()), download: name });
  a.click();
}
document.querySelectorAll("[data-export]").forEach((b) => b.onclick = () => {
  const spec = gridSpec();
  if (grid.selected.size) spec.filters = [{ field: "hostname", op: "in", value: [...grid.selected] }];
  download(`/api/export/${b.dataset.export}`, spec);
});
document.querySelectorAll("[data-bulk]").forEach((b) => b.onclick = async () => {
  if (!grid.selected.size) return toast("Select one or more computers first.", true);
  const action = b.dataset.bulk;
  let value = null;
  if (["add_group", "remove_group", "set_state"].includes(action)) {
    value = await ask(action === "set_state" ? "New state (for example Active, Stock, Retired)" : "Group name");
    if (!value) return;
  }
  const r = await post("/api/bulk", { hostnames: [...grid.selected], action, value });
  toast(`${b.textContent.trim()}: ${r.count} computer${r.count === 1 ? "" : "s"}${r.note ? `. ${r.note}` : ""}`, !!r.note);
  loaders.computers(); pollStatus();
});

// ------------------------------------------------------------ asset page
let current = null;
async function openDevice(host) {
  if (location.hash !== `#asset/${host}`) history.pushState(null, "", `#asset/${encodeURIComponent(host)}`);
  current = host;
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === "computers"));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "asset"));
  $("#drawer").hidden = true;
  const d = await api(`/api/devices/${encodeURIComponent(host)}`);
  const v = d.device;
  const live = v.online == null ? `<span class="pill warn">not checked yet</span>` : v.online
    ? `<span class="pill good">online</span>` : `<span class="pill bad">offline${v.online_changed ? ` since ${esc(fmtDate(utcLocal(v.online_changed)))}` : ""}</span>`;
  const up = !isOff(v) && (v.uptime || v.last_boot) ? `<span class="uptime"><b>Up ${span((Date.now() - utc(v.uptime || v.last_boot)) / 1000)}</b> <span class="muted">since ${esc(fmtDate(utcLocal(v.uptime || v.last_boot)))}</span></span>` : "";
  $("#assettitle").innerHTML = `<div class="atitle">${statusDot(v)}${esc(v.hostname)}
    <span class="muted">${esc((v.os || "").replace("Microsoft ", ""))} ${esc(v.os_display_version || "")}</span></div>
    <div class="muted">${live} ${up} · ${esc(v.ip || "no IP")} · ${esc(v.fqdn || "")} ${v.state ? `· <span class="pill ${v.state === "Active" ? "good" : "mute"}">${esc(v.state)}</span>` : ""}
      ${v.online_checked ? `<span class="small">· checked ${agoUtc(v.online_checked)}</span>` : ""}</div>`;
  const itab = $("#assettabs [data-atab=intune]");
  itab.hidden = !d.intune;
  let atab = $("#assettabs .active")?.dataset.atab || "summary";
  if (atab === "intune" && !d.intune) atab = "summary";
  renderAssetTab(d, atab);
  $("#assettabs").querySelectorAll("button").forEach((b) => b.onclick = () => renderAssetTab(d, b.dataset.atab));
}
const kvRow = (k, v) => (v === null || v === undefined || v === "" ? "" : `<div class="kvr"><span>${k}</span><div>${v}</div></div>`);
function renderAssetTab(d, tab) {
  $("#assettabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.atab === tab));
  const v = d.device, el = $("#assetbody");
  const counts = { software: d.software.length, updates: d.updates.filter((u) => u.status === "pending").length, logons: d.logons.length,
    history: d.history.length, comments: d.comments.length, location: d.location.length, intune: d.intune?.apps?.length || 0,
    deployments: (d.deployments || []).filter((x) => ["queued", "sending", "running"].includes(x.status)).length || (d.deployments || []).length };
  $("#assettabs").querySelectorAll("button").forEach((b) => { const n = counts[b.dataset.atab]; b.querySelector("i") && (b.querySelector("i").textContent = n ? ` ${n}` : ""); });
  if (tab === "summary") {
    const running = d.fixes_running?.length ? `<div class="banner">Running on this PC: ${d.fixes_running.map(esc).join(", ")}. The result appears in History.</div>` : "";
    const wEnd = v.warranty_end ? new Date(v.warranty_end.replace(" ", "T")) : null;
    const wCls = wEnd ? (wEnd < new Date() ? "bad" : wEnd - new Date() < 90 * 864e5 ? "warn" : "good") : "";
    el.innerHTML = `${running}<div class="summary">
      <div class="panel"><h3>Hardware</h3>
        ${kvRow("Manufacturer", esc(v.manufacturer))}${kvRow("Model", esc(v.model))}${kvRow("Serial", esc(v.serial))}
        ${kvRow("Processor", esc(v.cpu))}${kvRow("Memory", v.ram_gb ? `${v.ram_gb} GB` : "")}${kvRow("Graphics", esc(v.gpu))}
        <h3>Operating system</h3>
        ${kvRow("OS", esc(v.os))}${kvRow("Version", esc(v.os_display_version))}${kvRow("Build", esc(v.os_build))}
        ${kvRow("Last boot", `${fmtDate(v.last_boot)} <span class="muted">${ago(v.last_boot)}</span>`)}
        ${kvRow("Last patch", `${fmtDate(v.last_patch_installed)} ${v.pending_updates ? `<span class="pill warn">${v.pending_updates} pending</span>` : ""} ${v.pending_reboot ? `<span class="pill warn">reboot pending</span>` : ""}`)}
        <h3>Network</h3>
        ${d.nics.map((n) => kvRow("Adapter", `${esc(n.description || "")}<br>${esc(n.mac)} · ${esc(n.ip || "")}`)).join("") || kvRow("Adapter", `${esc(v.mac || "unknown")}`)}
        ${kvRow("Switch port", v.switch_name ? (() => {
          const at = d.location.find((x) => x.switch_name === v.switch_name && x.port === v.switch_port) || {};
          return `<b>${esc(v.switch_name)}</b> ${portLink(v.switch_name, at.switch_ip, v.switch_port)} · VLAN ${esc(v.vlan ?? "?")}
            ${at.phone ? ` · behind phone ${esc(at.phone)}` : ""} <span class="muted">seen ${fmtDate(v.port_last_seen)}</span> ${viaPill(at.matched_by)}`;
        })() : `<span class="muted">not found on any switch${d.nics.length || v.mac ? "" : " (no MAC address known for this PC yet: it needs the agent, a WinRM scan or a DHCP lease)"}</span>`)}
        ${wifiRow(v, d.wifi)}
        <h3>Disks</h3>
        ${d.disks.map((k) => `<div class="disk"><div class="dl"><b>${esc(k.drive)}</b> ${k.free_gb} GB free of ${k.size_gb} GB</div>
          <div class="track"><div class="fill ${k.pct_free < 10 ? "bad" : k.pct_free < 20 ? "warn" : ""}" style="width:${100 - (k.pct_free || 0)}%"></div></div></div>`).join("") || `<p class="muted">No disk data yet.</p>`}
      </div>
      <div class="panel"><h3>Users</h3>
        ${kvRow("Signed in now", esc(v.current_user))}${kvRow("Last user", `${userNameLink(v.last_user, v.last_user_name)} <span class="muted">${fmtDate(v.last_user_logon)}</span>`)}
        <h3>Directory</h3>
        ${kvRow("AD enabled", v.ad_enabled === null ? "" : v.ad_enabled ? "Yes" : "No")}${kvRow("AD last logon", fmtDate(v.ad_last_logon))}
        ${kvRow("OU", esc(v.ou))}
        ${d.intune ? kvRow("Intune", `${intunePill(d.intune.compliance)} <span class="muted small">synced ${agoUtc(d.intune.last_sync) || "never"}${d.intune.user_upn ? ` · ${esc(d.intune.user_upn)}` : ""}</span>`) : ""}
        <h3>Lifecycle</h3>
        ${kvRow("Agent", v.agent_status ? `${agentPill(v)}${v.agent_note && v.agent_status !== "active" ? ` <span class="small">${esc(v.agent_note.split("\n")[0])}</span>` : ""} <span class="muted small">${v.agent_version ? `v${esc(v.agent_version)} · ` : ""}${v.agent_last_seen ? `last report ${agoUtc(v.agent_last_seen)}` : ""}</span>` : `<span class="muted">not installed</span>`)}
        ${kvRow("First seen", fmtDate(v.first_seen))}${kvRow("Last seen", fmtDate(v.last_seen))}${kvRow("Last scan", `${fmtDate(v.inventory_last_collected)} <span class="muted">${ago(v.inventory_last_collected)}</span>`)}
        <form id="lifeform" class="lifeform">
          <label>State <select name="state">${["Active", "Stock", "In repair", "Retired"].map((s) => `<option ${v.state === s ? "selected" : ""}>${s}</option>`).join("")}</select></label>
          <label>Location <input name="asset_location" value="${esc(v.asset_location || "")}"></label>
          <label>Purchased <input type="date" name="purchase_date" value="${(v.purchase_date || "").slice(0, 10)}"></label>
          <label>Warranty end <input type="date" name="warranty_end" value="${(v.warranty_end || "").slice(0, 10)}"> ${wEnd ? `<span class="pill ${wCls}">${wCls === "bad" ? "expired" : wCls === "warn" ? "expiring" : "in warranty"}</span>` : ""}</label>
          <button>Save</button>
        </form>
      </div>
      <div class="panel"><h3>Groups</h3>
        <div class="chips">${d.groups.map((g) => (d.rule_groups || []).includes(g)
          ? `<span class="chip" title="In this group because of the group's rules (Groups tab)">${esc(g)} <span class="muted small">rules</span></span>`
          : `<span class="chip">${esc(g)} <a data-rmgroup="${esc(g)}" title="Remove">×</a></span>`).join("") || `<span class="muted">None</span>`}</div>
        <form id="groupform" class="inline"><input name="g" placeholder="Add to group"><button class="ghost">Add</button></form>
        <h3>Custom fields</h3>
        ${Object.entries(d.custom_fields).map(([k, x]) => kvRow(esc(k), `${esc(x)} <a class="link" data-rmfield="${esc(k)}">remove</a>`)).join("") || `<p class="muted">None</p>`}
        <form id="fieldform" class="inline"><input name="n" placeholder="Field (e.g. Asset tag)"><input name="v" placeholder="Value"><button class="ghost">Set</button></form>
      </div></div>`;
    $("#lifeform").onsubmit = async (e) => {
      e.preventDefault(); const f = new FormData(e.target);
      await api(`/api/devices/${current}`, { method: "PATCH", body: JSON.stringify(Object.fromEntries(f)) }); toast("Saved"); openDevice(current);
    };
    $("#groupform").onsubmit = async (e) => { e.preventDefault(); const g = e.target.g.value.trim(); if (g) { await post(`/api/devices/${current}/groups`, { name: g }); openDevice(current); } };
    $("#fieldform").onsubmit = async (e) => { e.preventDefault(); const n = e.target.n.value.trim(); if (n) { await api(`/api/devices/${current}/fields`, { method: "PUT", body: JSON.stringify({ name: n, value: e.target.v.value }) }); openDevice(current); } };
    el.querySelectorAll("[data-rmgroup]").forEach((a) => a.onclick = async () => {
      try { await api(`/api/devices/${current}/groups/${encodeURIComponent(a.dataset.rmgroup)}`, { method: "DELETE" }); } catch (e) { toast(errText(e), true); }
      openDevice(current); });
    el.querySelectorAll("[data-rmfield]").forEach((a) => a.onclick = async () => { await api(`/api/devices/${current}/fields`, { method: "PUT", body: JSON.stringify({ name: a.dataset.rmfield, value: "" }) }); openDevice(current); });
  } else if (tab === "software") {
    const behind = d.software.filter((s) => s.status === "outdated").length;
    el.innerHTML = `<div class="toolbar"><input id="swf" placeholder="Filter software">
      <span class="muted">${behind ? `${behind} behind the latest version` : "Nothing behind the latest version"}</span></div><div id="swt"></div>`;
    table($("#swt"), d.software, ["name", "version", "latest_version", "status", "publisher", "scope", "fix"], { filterEl: $("#swf"), sort: "name",
      labels: { latest_version: "latest", fix: "" },
      cell: { status: swPill, fix: (_, r) => `${swFixCell(r)} ${r.product_code && r.scope !== "user" ? `<span class="swmore">
        ${/^\{[0-9A-Fa-f-]{36}\}$/.test(r.product_code) ? `<a class="link small" data-swrep="${esc(r.product_code)}" data-name="${esc(r.name)}">Repair</a> · ` : ""}<a class="link small" data-swrm="${esc(r.product_code)}" data-name="${esc(r.name)}">Uninstall</a></span>` : ""}` } });
    const swact = (action, code, name, q) => async () => {
      const ra = await getRunAs();
      const f = await formModal(`<p>${esc(q)}</p>${signInField(ra, { note: SYSTEM_NOTE })}`);
      if (!f) return;
      try { const r = await post(`/api/devices/${encodeURIComponent(current)}/fix`, { action, value: code, credential_id: credVal(f.credential_id) }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    };
    el.onclick = (e) => {
      const a = e.target.closest("[data-swupd],[data-swrm],[data-swrep]"); if (!a) return;
      if (a.dataset.swupd) return appUpdate([current], a.dataset.swupd, a.dataset.name);
      if (a.dataset.swrm) return swact("app_uninstall", a.dataset.swrm, a.dataset.name, `Uninstall ${a.dataset.name} from ${current}? It runs silently as SYSTEM; anyone using it loses unsaved work in it. Programs without a silent uninstaller are refused, not half-removed.`)();
      swact("app_repair", a.dataset.swrep, a.dataset.name, `Repair ${a.dataset.name} on ${current}? Windows Installer reinstalls its files.`)();
    };
  } else if (tab === "updates") {
    const npend = d.updates.filter((u) => u.status === "pending").length;
    el.innerHTML = `<h2>Pending ${npend ? `<button class="small" id="wuinstall">Install ${npend} pending update${npend === 1 ? "" : "s"}</button>` : ""}</h2>
      <div id="up1"></div><h2>Installed</h2><div id="up2"></div>`;
    $("#wuinstall") && ($("#wuinstall").onclick = () => runFix("windows_updates"));
    table($("#up1"), d.updates.filter((u) => u.status === "pending"), ["kb", "title", "severity"]);
    table($("#up2"), d.updates.filter((u) => u.status === "installed"), ["kb", "title", "installed_on"], { sort: "installed_on" });
  } else if (tab === "location") {
    el.innerHTML = `<p class="muted">Every access port this PC's network adapters have been seen on, matched by MAC address
      (uplinks to other switches excluded). Click a port to see everything else on it.</p><div id="loc"></div>
      ${d.wifi.length ? `<h2>Wi-Fi access points</h2><p class="muted">Each access point this PC has been on, newest first, from the PC's own scan or the
        wireless controller. The switch port is where that access point is plugged in.</p><div id="wloc"></div>` : ""}`;
    if (d.wifi.length) table($("#wloc"), d.wifi, ["ap", "ssid", "port", "bssid", "mac", "source", "first_seen", "last_seen"], {
      labels: { ap: "access point", ssid: "Wi-Fi network", port: "AP switch port", source: "from" },
      cell: { port: (v, r) => (v ? `${esc(r.switch_name)} ${portLink(r.switch_name, r.switch_ip, v)}` : ""),
        source: (v) => esc(v === "pc" ? "PC scan" : WLC_KIND[v] || v) } });
    table($("#loc"), d.location, ["switch_name", "port", "port_alias", "vlan", "phone", "mac", "matched_by", "first_seen", "last_seen"], {
      labels: { phone: "behind phone", matched_by: "MAC from" },
      cell: { port: (v, r) => portLink(r.switch_name, r.switch_ip, v), matched_by: (v) => esc(v) } });
  } else if (tab === "logons") {
    el.innerHTML = `<h2>Users on this PC</h2><div id="lg1"></div><h2>Logon events</h2><div id="lg2"></div>`;
    table($("#lg1"), d.users, ["username", "last_logon", "first_logon", "logon_count"], { cell: { username: userLink } });
    table($("#lg2"), d.logons, ["time", "username", "logon_type", "ip", "dc"], { labels: { dc: "domain controller" },
      cell: { username: userLink, logon_type: logonType, dc: dcCell } });
  } else if (tab === "processes") {
    loadProcesses(el);
  } else if (tab === "services") {
    loadServices(el);
  } else if (tab === "registry") {
    loadRegistry(el);
  } else if (tab === "printers") {
    loadPrinters(el);
  } else if (tab === "accounts") {
    loadAccounts(el);
  } else if (tab === "sessions") {
    loadSessions(el);
  } else if (tab === "command") {
    loadCommand(el);
  } else if (tab === "wmi") {
    loadWmi(el);
  } else if (tab === "perf") {
    loadPerf(el);
  } else if (tab === "events") {
    loadEvents(el);
  } else if (tab === "tasks") {
    loadTasks(el);
  } else if (tab === "shares") {
    loadShares(el);
  } else if (tab === "network") {
    loadNetwork(el);
  } else if (tab === "devices") {
    loadDevices(el);
  } else if (tab === "files") {
    loadFiles(el);
  } else if (tab === "security") {
    loadSecurity(el);
  } else if (tab === "adtools") {
    loadAdTab(el);
  } else if (tab === "deployments") {
    el.innerHTML = `<p class="muted">Software and fixes pushed to this PC, newest first. Waiting items run when the PC is online.</p><div id="pcdep"></div>`;
    depTable($("#pcdep"), d.deployments || [], false);
  } else if (tab === "history") {
    el.innerHTML = `<div id="hist"></div>`;
    table($("#hist"), d.history, ["time", "kind", "detail"], { cell: { kind: (k) => `<span class="pill mute">${esc(k.replaceAll("_", " "))}</span>` } });
  } else if (tab === "comments") {
    el.innerHTML = `<form id="cform" class="cform"><textarea name="t" rows="3" placeholder="Add a note about this computer"></textarea><button>Add comment</button></form>
      ${d.comments.map((c) => `<div class="comment"><div class="muted">${esc(c.author || "")} · ${esc(c.created)}</div>${esc(c.text)}</div>`).join("") || `<p class="muted">No comments yet.</p>`}`;
    $("#cform").onsubmit = async (e) => { e.preventDefault(); const t = e.target.t.value.trim(); if (t) { await post(`/api/devices/${current}/comments`, { text: t }); openDevice(current); } };
  } else if (tab === "intune") {
    intuneTab(el, d.intune);
  } else if (tab === "jira") {
    jiraTab(el, "pc", current);
  } else if (tab === "rc") {
    rcTab(el, current);
  }
}
document.querySelectorAll("[data-act]").forEach((b) => b.onclick = async () => {
  const act = b.dataset.act, host = current;
  if (act === "rdp") { location.href = `/api/devices/${encodeURIComponent(host)}/rdp`; return; }
  if (act === "cshare" || act === "admin") {
    const path = `\\\\${host}\\${act === "cshare" ? "c$" : "admin$"}`;
    try { await navigator.clipboard.writeText(path); toast(`Copied ${path}. Paste it into File Explorer.`); } catch { toast(path); }
    return;
  }
  if (act === "back") { showTab("computers"); return; }
  if (act === "dameware") { dameware(host); return; }
  if (act === "rc") { rcOpen(host); return; }
  if (act === "reboot" && !(await confirmBox(`Reboot ${host} now? Anyone signed in will lose unsaved work.`))) return;
  b.disabled = true;
  try {
    const r = await post(`/api/devices/${encodeURIComponent(host)}/action/${act}`, {});
    toast(r.output, !r.ok);
    if (act === "rescan") pollStatus();
  } catch (e) { toast(e.message, true); }
  b.disabled = false;
});

// ------------------------------------------------------------ who a deployment signs in as, and runs as on the PC
// Least privileged first. A script's "Select on deployment" asks here; other actions only pick the sign-in account.
const RUN_MODE_HELP = {
  user: "runs in the signed-in user's session with their own rights; waits if nobody is signed in",
  account: "runs as the account that signs in to the PC (the scan credentials, or the account picked here)",
  system: "runs as the PC's built-in System account (full rights on the PC)",
};
const getRunAs = () => api("/api/run-as").catch(() => ({ modes: {}, script_modes: {}, accounts: [], service: { id: 0, account: "" } }));
const acctLabel = (a) => `${esc(a.name)}${a.username ? ` (${esc(a.username)})` : ""}`;
// "Sign in with": "" = the scan credentials, else a credential id (0 = this server's own account)
function signInField(ra, { selected = "", label = "Sign in with", note = "" } = {}) {
  const sel = (v) => (String(selected) === String(v) ? "selected" : "");
  return `<label>${label} <select name="credential_id">
      <option value="" ${sel("")}>Scanning credentials (the accounts ticked on the scan targets)</option>
      ${ra.accounts.map((a) => `<option value="${a.id}" ${sel(a.id)}>${acctLabel(a)}</option>`).join("")}
      <option value="${ra.service.id}" ${sel(ra.service.id)}>This server's own account: ${esc(ra.service.account)}</option></select></label>
    ${note ? `<p class="muted small">${note}</p>` : ""}`;
}
const credVal = (v) => (v === "" || v == null ? null : Number(v));
// A script's Run as when it's chosen at deployment: the three modes, then each saved account (runs as that account)
function runAsField(ra, selected = "user") {
  const opt = (v, l, h) => `<option value="${v}" ${v === selected ? "selected" : ""} title="${esc(h || "")}">${l}</option>`;
  return `<label>Run as <select name="runas">
      <optgroup label="Run mode">${Object.entries(ra.modes).map(([k, l]) => opt(k, esc(l) + (k === "user" ? " (least privilege)" : ""), RUN_MODE_HELP[k])).join("")}</optgroup>
      <optgroup label="A saved account (signs in and runs as it)">${ra.accounts.map((a) => opt(`cred:${a.id}`, acctLabel(a))).join("")}
        ${opt(`cred:${ra.service.id}`, `This server's own account: ${esc(ra.service.account)} (no network access)`)}</optgroup></select></label>
    <p class="muted small" data-runhelp></p>`;
}
const runAsReq = (v) => (String(v).startsWith("cred:") ? { run_mode: "account", credential_id: Number(v.slice(5)) } : { run_mode: v, credential_id: null });
function wireRunHelp(form) {
  const h = form.querySelector("[data-runhelp]"); if (!h || !form.runas) return;
  const sync = () => { const v = form.runas.value; h.textContent = v.startsWith("cred:") ? "Signs in to the PC with this account and runs the script as it (it needs to be an administrator on the PC)." : `This ${RUN_MODE_HELP[v] || ""}.`; };
  form.runas.addEventListener("change", sync); sync();
}
const SYSTEM_NOTE = "This runs as the PC's System account (Windows only allows it that way). The account above only signs in to start it.";

// ------------------------------------------------------------ app catalog and one-click fixes
const SW_PILL = { current: "good", outdated: "warn", unknown: "mute", ignored: "mute" };
const swPill = (v) => (v ? `<span class="pill ${SW_PILL[v] || "mute"}">${v === "unknown" ? "not in catalog" : esc(v)}</span>` : "");
function swFixCell(r) {
  if (r.status !== "outdated" || !r.catalog_id) return "";
  if (r.scope === "user") return `<span class="muted small" title="Installed for one user only. Update it from that user's session, or install it machine-wide.">per-user install</span>`;
  if (r.match_method === "family") return `<span class="muted small" title="Several catalog packages fit (for example 32-bit and 64-bit). Add a rule in Settings > App catalog to pick one.">pick package</span>`;
  return `<button class="small" data-swupd="${esc(r.catalog_id)}" data-name="${esc(r.name)}">Update</button>`;
}
async function appUpdate(hosts, pkg, name) {
  const n = hosts.length, ra = await getRunAs();
  const f = await formModal(`<p>${esc(`Update ${name} to the latest version with winget (${pkg}) on ${n === 1 ? hosts[0] : `${n} computers`}? ` +
    "The app is closed and updated silently; anyone using it loses unsaved work in it.")}</p>${signInField(ra, { note: SYSTEM_NOTE })}`);
  if (!f) return;
  const cred = credVal(f.credential_id);
  try {
    const r = n === 1 ? await post(`/api/devices/${encodeURIComponent(hosts[0])}/fix`, { action: "app_update", value: pkg, credential_id: cred })
      : await post("/api/fix/bulk", { action: "app_update", value: pkg, hostnames: hosts, credential_id: cred });
    toast(r.output, !r.ok);
  } catch (e) { toast(errText(e), true); }
}
const WU_AFTER_FIELD = `<label>If an update needs a restart <select name="after"><option value="notify">Ask the user to restart (pop-up message)</option>
    <option value="restart">Restart the PC 5 minutes after installing (the user sees a countdown)</option><option value="none">Do nothing (the PC shows “reboot pending”)</option></select></label>
  <p class="muted small">Installs everything Windows Update (or your WSUS) offers. Runs in the background; offline PCs get it when they come back.</p>`;
const SERVICES = { WinDefend: "Microsoft Defender Antivirus", wuauserv: "Windows Update", BITS: "Background Intelligent Transfer (BITS)" };
async function runFix(action) {
  const host = current, ra = await getRunAs();
  let value = null, f = null;
  const SIGN = signInField(ra, { note: action === "windows_updates" ? SYSTEM_NOTE : "Runs with the rights of the account that signs in." });
  if (action === "cancel_reboot") {
    f = await formModal(`<p>${esc(`Cancel a reboot scheduled on ${host}?`)}</p>${SIGN}`);
  } else if (action === "windows_updates") {
    f = await formModal(`<h3>Install Windows updates on ${esc(host)}</h3>${WU_AFTER_FIELD}${SIGN}`);
    if (f) value = f.after;
  } else if (action === "start_service") {
    f = await formModal(`<h3>Start a service on ${esc(host)}</h3><label>Service <select name="svc">${Object.entries(SERVICES).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("")}</select></label>
      <p class="muted">Only starts it if it is stopped. A service disabled by policy is left alone.</p>${SIGN}`);
    if (f) value = f.svc;
  } else if (action === "reboot") {
    const h = String((await getSettings())?.["fix:reboot_hour"] ?? 2).padStart(2, "0");
    f = await formModal(`<h3>Schedule a reboot of ${esc(host)}</h3>
      <label>When <select name="when"><option value="tonight">Tonight at ${h}:00 (PC local time)</option><option value="soon">In 5 minutes</option></select></label>
      <p class="muted">The signed-in user sees a notice and can save their work. You can cancel it until then.</p>${SIGN}`);
    if (f) value = f.when;
  } else f = await formModal(SIGN);
  if (!f) return;
  try {
    const r = await post(`/api/devices/${encodeURIComponent(host)}/fix`, { action, value, credential_id: credVal(f.credential_id) });
    toast(r.output, !r.ok);
    openDevice(host);
  } catch (e) { toast(errText(e), true); }
}
document.querySelectorAll("[data-fix]").forEach((b) => b.onclick = async () => { b.disabled = true; try { await runFix(b.dataset.fix); } finally { b.disabled = false; } });

// ------------------------------------------------------------ scripts: a library, and running one on one PC or many
const LANGS = { powershell: "PowerShell", cmd: "Command prompt" };
let scriptData = null;
const getScripts = async () => (scriptData = await api("/api/scripts"));
async function loadScripts() {
  const d = await getScripts();
  const render = () => {
    const f = $("#scf").value.toLowerCase();
    const rows = d.scripts.filter((x) => [x.name, x.description, x.body].some((v) => String(v || "").toLowerCase().includes(f)));
    table($("#sctable"), rows.map((x) => ({ ...x, act: x.id })), ["name", "language", "run_mode", "description", "runs", "timeout_min", "updated", "who", "act"], {
      labels: { timeout_min: "time limit", who: "by", act: "", run_mode: "run mode" },
      cell: { name: (v, r) => `<a class="link" data-scedit="${r.id}">${esc(v)}</a>`, language: (v) => esc(LANGS[v] || v),
        run_mode: (v) => `<span class="pill ${v === "system" ? "warn" : v === "select" ? "mute" : "good"}">${esc((d.run_modes || {})[v] || v)}</span>`,
        description: (v) => `<span class="longtext small">${esc(v || "")}</span>`, timeout_min: (v) => `${esc(v)} min`, updated: (v) => esc(v || ""),
        runs: (v, r) => (v ? `${v} <span class="muted small">(${r.ok} ok, ${r.failed} failed)</span>` : `<span class="muted">never</span>`),
        act: (id) => `<a class="link" data-scrun="${id}">Run…</a> &nbsp; <a class="link" data-scdel="${id}">Delete</a>` } });
    const byId = (id) => d.scripts.find((x) => String(x.id) === String(id));
    $("#sctable").querySelectorAll("[data-scedit]").forEach((a) => a.onclick = () => editScript(byId(a.dataset.scedit)));
    $("#sctable").querySelectorAll("[data-scrun]").forEach((a) => a.onclick = () => runScriptDialog({ scriptId: +a.dataset.scrun, hosts: [...grid.selected] }));
    $("#sctable").querySelectorAll("[data-scdel]").forEach((a) => a.onclick = async () => {
      if (!(await confirmBox(`Delete the script ${byId(a.dataset.scdel).name}? Pushes already queued still run the text they were queued with.`))) return;
      try { await api(`/api/scripts/${a.dataset.scdel}`, { method: "DELETE" }); toast("Deleted."); } catch (e) { toast(errText(e), true); }
      loadScripts();
    });
  };
  $("#scf").oninput = render;
  render();
}
const langSelect = (v) => `<select name="language">${Object.entries(LANGS).map(([k, l]) => `<option value="${k}" ${v === k ? "selected" : ""}>${l}</option>`).join("")}</select>`;
const SCRIPT_HELP = `<p class="muted small">Runs hidden, with nobody to answer prompts, so make it silent.
  Exit code 0 counts as success, anything else as failed (in PowerShell, <code>exit 1</code> or an error with <code>-ErrorAction Stop</code>).
  Everything it prints is kept (the last 3,500 characters).</p>`;
async function editScript(x = {}) {
  const f = await formModal(`<h3>${x.id ? "Edit script" : "New script"}</h3>
    <label>Name <input name="name" value="${esc(x.name || "")}" maxlength="128" required></label>
    <label>What it does <input name="description" value="${esc(x.description || "")}" placeholder="optional"></label>
    <div class="row"><label>Language ${langSelect(x.language || "powershell")}</label>
      <label>Time limit (minutes) <input name="timeout_min" type="number" min="1" max="240" value="${esc(x.timeout_min || 30)}"></label></div>
    <label>Script <textarea name="body" class="code" rows="16" spellcheck="false" required>${esc(x.body || "")}</textarea></label>
    <fieldset class="runmode"><legend>Run mode</legend>${runModeRadios(x.run_mode || "select")}</fieldset>${SCRIPT_HELP}`, true);
  if (!f) return;
  try {
    await (x.id ? api(`/api/scripts/${x.id}`, { method: "PUT", body: JSON.stringify(f) }) : post("/api/scripts", f));
    toast("Saved."); loadScripts();
  } catch (e) { toast(errText(e), true); }
}
$("#scnew").onclick = () => editScript();
// Like a deployment package's Run mode: "Select on deployment" (ask each time) or a predefined account.
function runModeRadios(v) {
  const r = (k, l, h) => `<label class="check"><input type="radio" name="run_mode" value="${k}" ${v === k ? "checked" : ""}> <span><b>${l}</b><br><span class="muted small">${h}</span></span></label>`;
  return `<div class="muted small">User defined</div>${r("select", "Select on deployment", "whoever deploys it picks the account each time (recommended)")}
    <div class="muted small">Predefined</div>${r("user", "Currently logged on user", "least privilege: " + RUN_MODE_HELP.user)}
    ${r("account", "Scanning credentials", RUN_MODE_HELP.account)}${r("system", "System account", RUN_MODE_HELP.system)}`;
}
const splitHosts = (t) => String(t || "").split(/[\s,;]+/).map((h) => h.trim()).filter(Boolean);
async function runScriptDialog({ scriptId = null, hosts = [], group = null } = {}) {
  const d = (!group && scriptData) || (await getScripts().catch(() => ({ scripts: [], groups: [] })));
  const ra = await getRunAs();
  const one = hosts.length === 1 && !scriptId ? hosts[0] : null;
  const f = await formModal(`<h3>Run a script${one ? ` on ${esc(one)}` : ""}</h3>
    <label>Script <select name="sid"><option value="">A one-off command (type it below)</option>
      ${d.scripts.map((x) => `<option value="${x.id}" ${x.id === scriptId ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select></label>
    <div id="sc-adhoc"><div class="row"><label>Language ${langSelect("powershell")}</label>
        <label>Time limit (minutes) <input name="timeout" type="number" min="1" max="240" value="10"></label></div>
      <label>Command <textarea name="body" class="code" rows="8" spellcheck="false" placeholder="for example: ipconfig /flushdns"></textarea></label></div>
    <pre id="sc-preview" class="code small" hidden></pre>
    <div id="sc-runas">${runAsField(ra)}</div><p id="sc-fixed" class="small" hidden></p>
    ${one ? "" : `<label>On <select name="on">
        <option value="sel" ${hosts.length ? "selected" : ""}>the ${hosts.length} computer${hosts.length === 1 ? "" : "s"} selected in Devices</option>
        <option value="group" ${hosts.length ? "" : "selected"}>every computer in a group</option><option value="list">these computers</option></select></label>
      <label id="sc-group">Group <select name="group">${(d.groups || []).map((g) => `<option ${g === group ? "selected" : ""}>${esc(g)}</option>`).join("") || "<option value=''>(no groups yet)</option>"}</select></label>
      <label id="sc-list">Computer names (one per line, or separated by commas) <textarea name="list" rows="4">${esc(hosts.join("\n"))}</textarea></label>`}
    ${SCRIPT_HELP}<p class="muted small">Offline PCs get it when they come back online. Follow it in Software &gt; Deployments.</p>`, true, (form) => {
    const sync = () => {
      const x = d.scripts.find((s) => String(s.id) === form.sid.value);
      form.querySelector("#sc-adhoc").hidden = !!x;
      const pv = form.querySelector("#sc-preview"); pv.hidden = !x; pv.textContent = x ? `${LANGS[x.language]}, stops after ${x.timeout_min} min\n\n${x.body}` : "";
      const fixed = x && x.run_mode !== "select" ? x.run_mode : null;
      form.querySelector("#sc-runas").hidden = !!fixed; form.querySelector("#sc-fixed").hidden = !fixed;
      if (fixed) form.querySelector("#sc-fixed").innerHTML = `Run as: <b>${esc(ra.modes[fixed])}</b> <span class="muted">(set on the script: ${esc(RUN_MODE_HELP[fixed])}. Change it in Software &gt; Scripts.)</span>`;
      if (form.on) { form.querySelector("#sc-group").hidden = form.on.value !== "group"; form.querySelector("#sc-list").hidden = form.on.value !== "list"; }
    };
    form.sid.onchange = sync; if (form.on) form.on.onchange = sync; sync(); wireRunHelp(form);
  });
  if (!f) return;
  const x = d.scripts.find((s) => String(s.id) === f.sid);
  const fixed = x && x.run_mode !== "select" ? x.run_mode : null;
  const ras = fixed ? { run_mode: fixed, credential_id: null } : runAsReq(f.runas);
  const asWho = ras.credential_id != null ? (ras.credential_id === ra.service.id ? "this server's own account" : (ra.accounts.find((a) => a.id === ras.credential_id) || {}).name || "the picked account") : ra.modes[ras.run_mode];
  const req = { action: "script", value: x ? String(x.id) : null, adhoc: x ? null : { language: f.language, body: f.body, timeout: +f.timeout || 10 }, ...ras };
  if (!x && !f.body.trim()) return toast("Type a command, or pick a saved script.", true);
  const what = x ? x.name : `the command “${f.body.trim().split("\n")[0].slice(0, 60)}”`;
  let where, body;
  if (one) where = one;
  else if (f.on === "group") { if (!f.group) return toast("Pick a group.", true); body = { ...req, group: f.group }; where = `every computer in the group ${f.group}`; }
  else { const h = f.on === "list" ? splitHosts(f.list) : hosts; if (!h.length) return toast("No computers picked.", true); body = { ...req, hostnames: h }; where = h.length === 1 ? h[0] : `${h.length} computers`; }
  if (!(await confirmBox(`Run ${what} as ${asWho} on ${where}?`))) return;
  try {
    const r = one ? await post(`/api/devices/${encodeURIComponent(one)}/fix`, req) : await post("/api/fix/bulk", body);
    toast(r.output, !r.ok);
    if (one && current === one) openDevice(one);
  } catch (e) { toast(errText(e), true); }
}
$("#runscript").onclick = () => runScriptDialog({ hosts: [current] });
const openFails = new Set();   // live Scanning view: which "latest failures" lists are open (survives the refresh)
// ------------------------------------------------------------ push the NetInventory Agent over WinRM (agentpush.py)
async function pushAgentDialog(hosts, group = null) {
  let d;
  try { d = await api("/api/agents/push"); } catch (e) { return toast(errText(e), true); }
  if (!d.https) return toast("This server isn't on HTTPS yet. Agents only talk HTTPS: set up the certificate in Settings first.", true);
  const one = !group && hosts.length === 1 ? hosts[0] : null;
  const who = group ? `every computer in the group ${group}` : one || `${hosts.length} computers`;
  const f = await formModal(`<h3>Push the agent to ${esc(who)}</h3>
    <p class="muted small">Installs (or updates) the NetInventory Agent over WinRM with the account picked below, the same way as other
      deployments: no download on the PC and no enrollment token needed. Each PC gets a one-time ticket, is approved
      automatically, and only counts as done once its agent has reported to this server.</p>
    <label>Install using <select name="credential_id">
      <option value="">The scan credentials (from the scan targets)${d.credential ? "" : " (none set up)"}</option>
      ${(d.accounts || []).map((a) => `<option value="${a.id}">${esc(a.name)}${a.username ? ` (${esc(a.username)})` : ""}</option>`).join("")}
      <option value="0">This server's own Windows account: ${esc(d.service_account || "")}</option></select></label>
    <p class="muted small">The account needs to be an administrator on the PCs. To use another admin account, add it in Settings, Credentials first.</p>
    <label>Server address the PCs use <input name="server_url" value="${esc(d.server)}" required></label>
    ${d.saved ? "" : `<p class="muted small">Check this: it's the name and port PCs reach this server on (not localhost). It's saved for later pushes.</p>`}
    <label>Agent runs as <select name="run_as"><option value="LOCALSERVICE">Local Service (least rights, recommended)</option>
      <option value="SYSTEM">SYSTEM (also collects pending updates, per-user apps, local logons)</option></select></label>
    <label><input type="checkbox" name="remove"> Remove the agent instead</label>
    <p class="muted small">Package: ${d.package === "msi" ? "the agent MSI that came with this server" : "the agent scripts (this server has no MSI)"}.
      Offline PCs get it when they come back online. Follow it in Software &gt; Deployments or the Agent column.</p>`, true);
  if (!f) return;
  const what = f.remove ? "Remove the agent from" : "Install the agent on";
  if (!(await confirmBox(`${what} ${who}?`))) return;
  try {
    const r = await post("/api/agents/push", { hostnames: hosts, group, server_url: f.server_url, run_as: f.run_as, remove: !!f.remove,
      credential_id: f.credential_id === "" || f.credential_id == null ? null : Number(f.credential_id) });
    toast(r.output, !r.ok);
    if (one && current === one) openDevice(one); else if (!group) loaders.computers();
  } catch (e) { toast(errText(e), true); }
}
$("#pushagent").onclick = () => pushAgentDialog([current]);
$("#pushrc").onclick = () => pushRcDialog([current]);
$("#bulkrc").onclick = () => grid.selected.size ? pushRcDialog([...grid.selected]) : toast("Select one or more computers first.", true);
$("#bulkagent").onclick = () => grid.selected.size ? pushAgentDialog([...grid.selected]) : toast("Select one or more computers first.", true);
$("#bulkscript").onclick = () => grid.selected.size ? runScriptDialog({ hosts: [...grid.selected] }) : toast("Select one or more computers first.", true);
async function viewDeployment(id) {
  const r = await api(`/api/deployments/${id}`);
  const sc = r.script;
  await modal(`<h3>${esc(r.label)} on ${esc(r.hostname)}</h3><p>${depStatus(r.status, r)} queued ${esc(r.created || "")} by ${esc(r.who || "?")}${r.finished ? `, finished ${esc(r.finished)}` : ""}</p>
    <h4>Result</h4><pre class="code small">${esc(r.message || "(nothing yet)")}</pre>
    ${sc ? `<h4>What ran (${esc(LANGS[sc.language] || sc.language)}, up to ${esc(sc.timeout)} min)</h4><pre class="code small">${esc(sc.body)}</pre>` : ""}`);
}

// ------------------------------------------------------------ live tools: processes and services (over WinRM)
async function loadProcesses(el) {
  el.innerHTML = `<div class="toolbar"><input id="prf" placeholder="Filter by name, user or path"><button class="ghost" id="prref">Refresh</button>
    <span class="muted small">Live from ${esc(current)} over WinRM, sorted by memory.</span></div><div id="prt"><p class="muted"><span class="spinner tiny"></span> Asking ${esc(current)}…</p></div>`;
  $("#prref").onclick = () => loadProcesses(el);
  let rows;
  try { rows = await api(`/api/devices/${encodeURIComponent(current)}/processes`); } catch (e) { $("#prt").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; return; }
  table($("#prt"), rows.map((r) => ({ ...r, act: r.pid })), ["name", "pid", "user", "cpu_pct", "mem_mb", "threads", "session", "started", "path", "act"], { filterEl: $("#prf"),
    labels: { cpu_pct: "CPU %", mem_mb: "memory MB", act: "" },
    cell: { started: (v) => esc(fmtDate(utcLocal(v))), path: (v, r) => `<span class="small muted" title="${esc(r.cmd || "")}">${esc(v || "")}</span>`,
      act: (pid, r) => r.protected ? `<span class="muted small" title="Windows system process">system</span>` : `<a class="link" data-kill="${pid}" data-name="${esc(r.name)}">End</a>` } });
  $("#prt").addEventListener("click", async (e) => {
    const a = e.target.closest("[data-kill]"); if (!a) return;
    if (!(await confirmBox(`End ${a.dataset.name} (PID ${a.dataset.kill}) on ${current}? Unsaved work in it is lost.`))) return;
    try { const r = await post(`/api/devices/${encodeURIComponent(current)}/processes/kill`, { pid: +a.dataset.kill, name: a.dataset.name }); toast(r.output, !r.ok); }
    catch (er) { toast(errText(er), true); }
    loadProcesses(el);
  });
}
const SVC_ACT = [["start", "Start"], ["stop", "Stop"], ["restart", "Restart"], ["auto", "Automatic"], ["delayed", "Automatic (delayed)"], ["manual", "Manual"], ["disabled", "Disabled"]];
async function loadServices(el) {
  el.innerHTML = `<div class="toolbar"><input id="svf" placeholder="Filter services"><label class="muted">Show <select id="svshow"><option value="">All</option>
    <option value="Running">Running</option><option value="Stopped">Stopped</option><option value="autostop">Automatic but stopped</option></select></label>
    <button class="ghost" id="svref">Refresh</button></div><div id="svt"><p class="muted"><span class="spinner tiny"></span> Asking ${esc(current)}…</p></div>`;
  $("#svref").onclick = () => loadServices(el);
  let rows;
  try { rows = await api(`/api/devices/${encodeURIComponent(current)}/services`); } catch (e) { $("#svt").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; return; }
  const draw = () => {
    const sh = $("#svshow").value;
    const list = rows.filter((r) => !sh || (sh === "autostop" ? r.start === "Auto" && r.state !== "Running" : r.state === sh));
    table($("#svt"), list.map((r) => ({ ...r, act: r.name })), ["display", "name", "state", "start", "account", "act"], { filterEl: $("#svf"),
      labels: { display: "service", start: "start type", account: "runs as", act: "" },
      cell: { display: (v, r) => `<span title="${esc(r.description || "")}">${esc(v)}</span>`,
        state: (v) => `<span class="pill ${v === "Running" ? "good" : v === "Stopped" ? "mute" : "warn"}">${esc(v)}</span>`,
        start: (v, r) => esc(v) + (r.delayed ? " (delayed)" : ""),
        act: (n, r) => `<select class="small" data-svc="${esc(n)}"><option value="">Action…</option>${SVC_ACT.filter(([k]) => !(r.protected && ["stop", "restart", "manual", "disabled"].includes(k)))
          .map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select>` } });
  };
  draw();
  $("#svshow").onchange = draw;
  $("#svt").addEventListener("change", async (e) => {
    const sel = e.target.closest("[data-svc]"); if (!sel || !sel.value) return;
    const act = sel.value, label = SVC_ACT.find((x) => x[0] === act)[1];
    if (!(await confirmBox(`${["auto", "delayed", "manual", "disabled"].includes(act) ? `Set the start type of ${sel.dataset.svc} to ${label}` : `${label} the service ${sel.dataset.svc}`} on ${current}?`))) { sel.value = ""; return; }
    sel.disabled = true;
    try { const r = await post(`/api/devices/${encodeURIComponent(current)}/services/action`, { name: sel.dataset.svc, action: act }); toast(r.output, !r.ok); }
    catch (er) { toast(errText(er), true); }
    loadServices(el);
  });
}

// ------------------------------------------------------------ registry, printers and drives, local accounts (live, over WinRM)
const asking = () => `<p class="muted"><span class="spinner tiny"></span> Asking ${esc(current)}…</p>`;
const toolErr = (el, e) => { el.innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; };
const hostApi = (p) => `/api/devices/${encodeURIComponent(current)}/${p}`;
let regPath = "HKLM\\SOFTWARE";
const REG_KIND = { String: "String (REG_SZ)", ExpandString: "Expandable string (REG_EXPAND_SZ)", DWord: "DWORD (32-bit number)", QWord: "QWORD (64-bit number)", MultiString: "Multi-string (one per line)" };
async function regChange(el, body, ask) {
  if (ask && !(await confirmBox(ask))) return;
  try { const r = await post(hostApi("registry"), { path: regPath, ...body }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
  loadRegistry(el);
}
async function regEdit(el, v = {}) {
  const f = await formModal(`<h3>${v.name !== undefined ? "Edit value" : "New value"} in ${esc(regPath)}</h3>
    <label>Name <input name="name" value="${esc(v.name ?? "")}" placeholder="empty = (Default)" ${v.name !== undefined ? "readonly" : ""}></label>
    <label>Type <select name="kind">${Object.entries(REG_KIND).filter(([k]) => !v.type || v.type === k || !REG_KIND[v.type]).map(([k, l]) => `<option value="${k}" ${v.type === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <label>Data <textarea name="data" class="code" rows="4" spellcheck="false">${esc(v.type === "DWord" ? String(v.data || "").split(" ")[0] : v.data ?? "")}</textarea></label>
    <p class="muted small">Numbers can be decimal or hex (0x1F). The old value is kept in the PC's History and the audit log.</p>`, true);
  if (!f) return;
  regChange(el, { op: "set", name: f.name, kind: f.kind, data: f.data }, `Set ${regPath}\\${f.name || "(Default)"} on ${current}?`);
}
async function loadRegistry(el) {
  el.innerHTML = `<div class="toolbar"><input id="regpath" class="wide" value="${esc(regPath)}" spellcheck="false"><button id="reggo">Open</button>
    <button class="ghost" id="regup">Up</button><button class="ghost" id="regnewk">New key</button><button class="ghost" id="regnewv">New value</button>
    <button class="ghost danger" id="regdelk">Delete this key</button></div>
    <p class="muted small">HKLM, HKU (each user by SID) and HKCR, live from ${esc(current)}. Every change is confirmed and logged with the old value. Account and security-policy keys (SAM, SECURITY, Lsa) are read-only here.</p>
    <div class="regcols"><div id="regkeys">${asking()}</div><div id="regvals"></div></div>`;
  const go = (p) => { regPath = p; loadRegistry(el); };
  $("#reggo").onclick = () => go($("#regpath").value.trim());
  $("#regpath").onkeydown = (e) => { if (e.key === "Enter") go($("#regpath").value.trim()); };
  $("#regup").onclick = () => regPath.includes("\\") && go(regPath.slice(0, regPath.lastIndexOf("\\")));
  $("#regnewv").onclick = () => regEdit(el);
  $("#regnewk").onclick = async () => { const n = await ask(`New key under ${regPath}`); if (n) regChange(el, { op: "new_key", name: n }); };
  $("#regdelk").onclick = () => regChange(el, { op: "delete_key" }, `Delete ${regPath} and everything under it on ${current}? This can't be undone from here.`);
  let d;
  try { d = await api(hostApi(`registry?path=${encodeURIComponent(regPath)}`)); } catch (e) { return toolErr($("#regkeys"), e); }
  regPath = d.path; $("#regpath").value = d.path;
  $("#regkeys").innerHTML = `<div class="regkeys">${d.subkeys.map((k) => `<a class="link" data-rk="${esc(k)}">${esc(k)}</a>`).join("") || `<span class="muted">No subkeys</span>`}</div>`;
  $("#regkeys").querySelectorAll("[data-rk]").forEach((a) => a.onclick = () => go(`${regPath}\\${a.dataset.rk}`));
  table($("#regvals"), d.values.map((v) => ({ ...v, act: v.name })), ["name", "type", "data", "act"], {
    labels: { act: "" },
    cell: { name: (v) => esc(v || "(Default)"), data: (v) => `<span class="longtext small code">${esc(v)}</span>`,
      act: (n, r) => `${REG_KIND[r.type] ? `<a class="link" data-rv="${esc(n)}">Edit</a> &nbsp; ` : ""}<a class="link" data-rdel="${esc(n)}">Delete</a>` } });
  $("#regvals").querySelectorAll("[data-rv]").forEach((a) => a.onclick = () => regEdit(el, d.values.find((v) => v.name === a.dataset.rv)));
  $("#regvals").querySelectorAll("[data-rdel]").forEach((a) => a.onclick = () => regChange(el, { op: "delete_value", name: a.dataset.rdel }, `Delete the value ${a.dataset.rdel || "(Default)"} in ${regPath} on ${current}?`));
}
async function loadPrinters(el) {
  el.innerHTML = `<div class="toolbar"><button id="pradd">Add a shared printer for every user</button><button class="ghost" id="prref2">Refresh</button></div>
    <h2>Printers</h2><div id="prtab">${asking()}</div>
    <h2>Mapped drives of users who are signed in</h2><p class="muted small">Persistent drive mappings (and shares used recently) from the registry of each signed-in user.</p><div id="drtab"></div>`;
  $("#prref2").onclick = () => loadPrinters(el);
  $("#pradd").onclick = async () => {
    const n = await ask("Shared printer, as \\\\server\\printer. It's added for every user of this PC (at their next sign-in).");
    if (!n) return;
    try { const r = await post(hostApi("printers"), { op: "add", name: n.trim() }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    loadPrinters(el);
  };
  let d;
  try { d = await api(hostApi("printers")); } catch (e) { return toolErr($("#prtab"), e); }
  table($("#prtab"), d.printers.map((p) => ({ ...p, act: p.name })), ["name", "status", "jobs", "driver", "port", "shared", "location", "act"], {
    labels: { act: "" },
    cell: { name: (v, r) => esc(v) + (r.machine_wide ? ` <span class="pill mute small">every user</span>` : r.network ? ` <span class="pill mute small">network</span>` : ""),
      shared: (v, r) => (v ? `yes (${esc(r.share || "")})` : ""), status: (v) => `<span class="pill ${v === "ready" ? "good" : v === "offline" || v === "stopped" ? "bad" : "mute"}">${esc(v || "")}</span>`,
      act: (n, r) => [!r.machine_wide && `<a class="link" data-pr="test" data-n="${esc(n)}">Test page</a>`, r.jobs && `<a class="link" data-pr="clear" data-n="${esc(n)}">Clear queue</a>`,
        `<a class="link" data-pr="remove" data-n="${esc(n)}">Remove</a>`].filter(Boolean).join(" &nbsp; ") } });
  $("#prtab").querySelectorAll("[data-pr]").forEach((a) => a.onclick = async () => {
    const op = a.dataset.pr, n = a.dataset.n;
    const q = { test: `Print a test page on ${n}?`, clear: `Delete every job waiting in the ${n} queue?`, remove: `Remove the printer ${n} from ${current}?` }[op];
    if (!(await confirmBox(q))) return;
    try { const r = await post(hostApi("printers"), { op, name: n }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    loadPrinters(el);
  });
  table($("#drtab"), d.drives, ["user", "drive", "path", "kind"], { cell: { user: (v) => esc(v || "") } });
}
async function loadAccounts(el) {
  el.innerHTML = `<div class="toolbar"><button id="admadd">Add to Administrators</button><button class="ghost" id="accref">Refresh</button></div>
    <h2>Members of the local Administrators group</h2><div id="admtab">${asking()}</div><h2>Local user accounts</h2><div id="lutab"></div>`;
  $("#accref").onclick = () => loadAccounts(el);
  const act = async (op, name, q) => {
    if (!(await confirmBox(q))) return;
    try { const r = await post(hostApi("accounts"), { op, name }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    loadAccounts(el);
  };
  $("#admadd").onclick = async () => {
    const n = await ask("User or group to add, as DOMAIN\\name (for example CORP\\Helpdesk)");
    if (n) act("add_admin", n.trim(), `Make ${n.trim()} a local administrator of ${current}?`);
  };
  let d;
  try { d = await api(hostApi("accounts")); } catch (e) { return toolErr($("#admtab"), e); }
  table($("#admtab"), d.members.map((m) => ({ ...m, act: m.name })), ["name", "type", "sid", "act"], {
    labels: { act: "" },
    cell: { name: (v, r) => esc(v) + (r.builtin ? ` <span class="pill mute small">built-in</span>` : r.local ? ` <span class="pill mute small">local</span>` : ""),
      sid: (v) => `<span class="muted small">${esc(v || "")}</span>`,
      act: (n, r) => (r.builtin ? "" : `<a class="link" data-rmadm="${esc(n)}">Remove</a>`) } });
  $("#admtab").querySelectorAll("[data-rmadm]").forEach((a) => a.onclick = () => act("remove_admin", a.dataset.rmadm, `Remove ${a.dataset.rmadm} from the local Administrators of ${current}? It takes effect at their next sign-in.`));
  table($("#lutab"), d.users.map((u) => ({ ...u, act: u.name })), ["name", "full_name", "enabled", "admin", "last_logon", "description", "act"], {
    labels: { act: "", last_logon: "last sign-in" },
    cell: { enabled: (v, r) => `<span class="pill ${v ? "good" : "mute"}">${v ? "enabled" : "disabled"}</span>` + (r.locked ? ` <span class="pill bad">locked</span>` : ""),
      admin: (v) => (v ? "yes" : ""), last_logon: (v) => esc(v ? fmtDate(utcLocal(v)) : "never"), description: (v) => `<span class="small muted">${esc(v || "")}</span>`,
      act: (n, r) => `<a class="link" data-lu="${r.enabled ? "disable" : "enable"}" data-n="${esc(n)}">${r.enabled ? "Disable" : "Enable"}</a>` } });
  $("#lutab").querySelectorAll("[data-lu]").forEach((a) => a.onclick = () => act(a.dataset.lu, a.dataset.n, `${a.dataset.lu === "disable" ? "Disable" : "Enable"} the local account ${a.dataset.n} on ${current}?`));
}

// ------------------------------------------------------------ power, sessions, pop-up messages, remote command, WMI (remote.py)
const POW_ASK = {
  shutdown: "Shut down", restart: "Restart", abort: "Cancel a pending shutdown or restart on", hibernate: "Hibernate", sleep: "Put to sleep",
  lock: "Lock the screen of", logoff_all: "Log off everyone signed in to",
};
async function powerDialog(host, op) {
  let body = { op };
  if (op === "shutdown" || op === "restart") {
    const f = await formModal(`<h3>${op === "shutdown" ? "Shut down" : "Restart"} ${esc(host)}</h3>
      <label>When <select name="minutes"><option value="0">Now</option><option value="1">In 1 minute</option><option value="5" ${op === "restart" ? "selected" : ""}>In 5 minutes</option>
        <option value="15">In 15 minutes</option><option value="60">In 1 hour</option></select></label>
      <label>Notice shown to the signed-in user <textarea name="message" rows="2">Your IT department is ${op === "shutdown" ? "shutting down" : "restarting"} this computer. Please save your work.</textarea></label>
      <p class="muted small">With a delay the user sees the notice and a countdown; Cancel pending shutdown stops it. ${op === "shutdown" ? "A shut-down PC only comes back with Wake on LAN or the power button." : ""}</p>`);
    if (!f) return;
    body = { op, minutes: +f.minutes, message: f.message };
    if (!(await confirmBox(`${POW_ASK[op]} ${host} ${body.minutes ? `in ${body.minutes} minute(s)` : "now"}? Unsaved work is lost.`))) return;
  } else {
    const extra = { hibernate: " It stays off until Wake on LAN or the power button.", logoff_all: " Unsaved work in every session is lost.", sleep: " It stays asleep until woken." }[op] || "";
    if (!(await confirmBox(`${POW_ASK[op]} ${host}?${extra}`))) return;
  }
  try { const r = await post(`/api/devices/${encodeURIComponent(host)}/power`, body); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
}
document.querySelectorAll("[data-pow]").forEach((b) => b.onclick = () => powerDialog(current, b.dataset.pow));
async function messageDialog(host, opts = {}) {
  if (!host) return toast("No computer known for this user yet.", true);
  const to = opts.user ? `${opts.user} on ${host}` : opts.session ? `session ${opts.session} on ${host}` : `everyone signed in to ${host}`;
  const f = await formModal(`<h3>Pop-up message to ${esc(to)}</h3>
    <label>Title <input name="title" value="Message from IT" maxlength="120"></label>
    <label>Message <textarea name="text" rows="4" maxlength="2000" required></textarea></label>
    <label>Stays on screen for <select name="seconds"><option value="60">1 minute</option><option value="300" selected>5 minutes</option>
      <option value="3600">1 hour</option><option value="86400">until they close it (24 hours)</option></select></label>
    <p class="muted small">One way: the user sees it and clicks OK; they can't reply. Logged in the PC's History.</p>`);
  if (!f || !f.text.trim()) return;
  try {
    const r = await post(`/api/devices/${encodeURIComponent(host)}/message`, { text: f.text, title: f.title, seconds: +f.seconds, user: opts.user || "", session: opts.session || 0 });
    toast(r.output, !r.ok);
  } catch (e) { toast(errText(e), true); }
}
$("#pcmessage").onclick = () => messageDialog(current);
$("#pcjira").onclick = () => jiraDialog("pc", current);
$("#userjira").onclick = () => jiraDialog("user", curUser);
$("#pcaudit").onclick = () => window.open(`/api/devices/${encodeURIComponent(current)}/audit`, "_blank");
$("#pcshot").onclick = async () => {
  const host = current;
  if (!(await confirmBox(`Take a screenshot of the screen of whoever is signed in to ${host}? They see a notice that IT took it. It isn't stored on the server, and it's written to the audit log.`))) return;
  toast(`Asking ${host} for a screenshot…`);
  let r;
  try { r = await post(`/api/devices/${encodeURIComponent(host)}/screenshot`, {}); } catch (e) { return toast(errText(e), true); }
  if (!r.ok) return toast(r.output, true);
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "");
  formModal(`<h3>Screen of ${esc(host)}</h3>${r.shots.map((s) => `<p><b>${esc(s.user)}</b> · <a class="link" download="${esc(host)}-${esc(s.user)}-${stamp}.png" href="data:image/png;base64,${s.png}">Save image</a></p>
    <img class="shot" src="data:image/png;base64,${s.png}" alt="Screen of ${esc(s.user)}">`).join("")}`, true);
};

async function loadSessions(el) {
  el.innerHTML = `<div class="toolbar"><button id="ssmsg">Message everyone</button><button class="ghost" id="ssref">Refresh</button>
    <span class="muted small">Everyone signed in to ${esc(current)}, at the console or over Remote Desktop.</span></div><div id="sst">${asking()}</div>`;
  $("#ssref").onclick = () => loadSessions(el);
  $("#ssmsg").onclick = () => messageDialog(current);
  let d;
  try { d = await api(hostApi("sessions")); } catch (e) { return toolErr($("#sst"), e); }
  table($("#sst"), d.sessions.map((s) => ({ ...s, act: s.id })), ["user", "session", "id", "state", "idle", "logon", "act"], {
    labels: { session: "type", idle: "idle", logon: "signed in", act: "" },
    cell: { user: (v) => userLink(String(v || "").toLowerCase()), session: (v) => esc(v ? (/^console$/i.test(v) ? "console" : /^rdp/i.test(v) ? "remote desktop" : v) : "(disconnected)"),
      state: (v) => `<span class="pill ${/^act/i.test(v) ? "good" : "mute"}">${esc(v)}</span>`, logon: (v) => esc(v),
      act: (id, r) => `<a class="link" data-ss="message" data-id="${id}" data-u="${esc(r.user)}">Message</a> &nbsp; ${/^disc/i.test(r.state) ? "" : `<a class="link" data-ss="disconnect" data-id="${id}" data-u="${esc(r.user)}">Disconnect</a> &nbsp; `}<a class="link" data-ss="logoff" data-id="${id}" data-u="${esc(r.user)}">Log off</a>` } });
  $("#sst").querySelectorAll("[data-ss]").forEach((a) => a.onclick = async () => {
    const op = a.dataset.ss, id = +a.dataset.id, u = a.dataset.u;
    if (op === "message") return messageDialog(current, { session: id });
    if (!(await confirmBox(op === "logoff" ? `Log off ${u} (session ${id}) on ${current}? Their unsaved work is lost.` : `Disconnect ${u} (session ${id}) on ${current}? Their programs keep running.`))) return;
    try { const r = await post(hostApi("sessions"), { op, id }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    loadSessions(el);
  });
}

const cmdHistory = [];
function loadCommand(el) {
  el.innerHTML = `<p class="muted small">Runs one command on ${esc(current)} as the scan account and shows what it printed (not interactive: no prompts,
    no windows). Stopped after the time limit. Every command is written to the audit log and the PC's History.</p>
    <form id="cmdform" class="cmdform"><div class="toolbar"><select name="shell"><option value="powershell">PowerShell</option><option value="cmd">cmd</option></select>
      <label class="muted">Time limit <select name="timeout"><option value="30">30 s</option><option value="60" selected>60 s</option><option value="100">100 s</option></select></label>
      <button type="submit" id="cmdrun">Run</button><span class="muted small">Ctrl+Enter runs</span></div>
      <textarea name="command" class="code" rows="4" spellcheck="false" placeholder="ipconfig /all"></textarea></form>
    <div id="cmdout">${cmdHistory.filter((h) => h.host === current).map(cmdBlock).join("")}</div>`;
  const form = $("#cmdform");
  form.command.onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); form.requestSubmit(); } };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const command = form.command.value.trim(); if (!command) return;
    const btn = $("#cmdrun"); btn.disabled = true; btn.textContent = "Running…";
    let h;
    try { const r = await post(hostApi("command"), { command, shell: form.shell.value, timeout: +form.timeout.value }); h = { ...r, command, shell: form.shell.value, host: current }; }
    catch (er) { h = { ok: false, command, shell: form.shell.value, host: current, status: "failed", output: errText(er) }; }
    cmdHistory.unshift(h); if (cmdHistory.length > 30) cmdHistory.pop();
    btn.disabled = false; btn.textContent = "Run";
    $("#cmdout").insertAdjacentHTML("afterbegin", cmdBlock(h));
  };
  form.command.focus();
}
const cmdBlock = (h) => `<div class="cmdblock"><div class="small"><span class="pill ${h.ok ? "good" : h.timed_out ? "warn" : "bad"}">${esc(h.status || (h.ok ? "done" : "failed"))}</span>
  <b class="code">${esc(h.shell === "cmd" ? "C:\\>" : "PS>")} ${esc(h.command)}</b></div><pre class="code small">${esc(h.output || "(no output)")}</pre></div>`;

const WMI_SAMPLES = [
  ["Installed hotfixes", "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering"],
  ["Automatic services not running", "SELECT Name, DisplayName, State FROM Win32_Service WHERE StartMode='Auto' AND State<>'Running'"],
  ["Disks", "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3"],
  ["BIOS", "SELECT Manufacturer, SMBIOSBIOSVersion, SerialNumber, ReleaseDate FROM Win32_BIOS"],
  ["Startup commands", "SELECT Name, Command, Location, User FROM Win32_StartupCommand"],
  ["Network adapters with IP", "SELECT Description, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled, MACAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"],
  ["Monitors", "SELECT InstanceName, ManufacturerName, SerialNumberID FROM WmiMonitorID", "root\\wmi"],
  ["Antivirus products", "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct", "root\\SecurityCenter2"],
];
let wmiNs = "root\\cimv2";
function wmiTable(el, rows) {
  const cols = [...new Set(rows.flatMap((r) => Object.keys(r)))].slice(0, 60);
  table(el, rows, cols, { cell: Object.fromEntries(cols.map((c) => [c, (v) => `<span class="small">${esc(v)}</span>`])) });
}
async function loadWmi(el) {
  el.innerHTML = `<h2>Query</h2><form id="wqlform"><div class="toolbar"><label class="muted">Namespace <input name="ns" value="${esc(wmiNs)}" spellcheck="false"></label>
      <select id="wqlsample"><option value="">Examples…</option>${WMI_SAMPLES.map((s, i) => `<option value="${i}">${esc(s[0])}</option>`).join("")}</select>
      <button type="submit">Run query</button><button type="button" class="ghost" id="wqlcsv">Copy as CSV</button></div>
    <textarea name="query" class="code" rows="2" spellcheck="false" placeholder="SELECT Name, State FROM Win32_Service WHERE StartMode='Auto'"></textarea></form>
    <div id="wqlout"></div>
    <h2>Browse</h2><div class="toolbar"><input id="wmifilter" placeholder="Filter classes (e.g. Win32_)"><span class="muted small" id="wminsl"></span></div>
    <div class="regcols"><div id="wmicls">${asking()}</div><div id="wmiinst"><p class="muted">Pick a class to see its instances on ${esc(current)}.</p></div></div>`;
  const form = $("#wqlform");
  let last = [];
  $("#wqlsample").onchange = (e) => { const s = WMI_SAMPLES[+e.target.value]; if (!s) return; form.query.value = s[1]; form.ns.value = s[2] || "root\\cimv2"; e.target.value = ""; };
  form.onsubmit = async (e) => {
    e.preventDefault();
    $("#wqlout").innerHTML = asking();
    try { const r = await post(hostApi("wmi"), { ns: form.ns.value.trim(), query: form.query.value }); last = r.rows; wmiTable($("#wqlout"), r.rows); }
    catch (er) { toolErr($("#wqlout"), er); }
  };
  $("#wqlcsv").onclick = async () => {
    if (!last.length) return toast("Run a query first.", true);
    const cols = [...new Set(last.flatMap((r) => Object.keys(r)))];
    const q = (v) => `"${String(v ?? "").replaceAll('"', '""')}"`;
    const csv = [cols.map(q).join(","), ...last.map((r) => cols.map((c) => q(r[c])).join(","))].join("\r\n");
    try { await navigator.clipboard.writeText(csv); toast(`Copied ${last.length} rows.`); } catch { toast("The browser didn't allow copying.", true); }
  };
  const browse = async (ns) => {
    wmiNs = ns; $("#wmicls").innerHTML = asking();
    let d;
    try { d = await api(hostApi(`wmi?ns=${encodeURIComponent(ns)}`)); } catch (e) { return toolErr($("#wmicls"), e); }
    $("#wminsl").textContent = `${d.namespace}: ${d.classes.length} classes`;
    const draw = () => {
      const f = $("#wmifilter").value.toLowerCase();
      const up = d.namespace.includes("\\") ? `<a class="link" data-wns="${esc(d.namespace.slice(0, d.namespace.lastIndexOf("\\")))}">‹ ${esc(d.namespace.slice(0, d.namespace.lastIndexOf("\\")))}</a>` : "";
      $("#wmicls").innerHTML = `<div class="regkeys">${up}${d.namespaces.map((n) => `<a class="link" data-wns="${esc(n)}">📁 ${esc(n.split("\\").pop())}</a>`).join("")}
        ${d.classes.filter((c) => !f || c.name.toLowerCase().includes(f)).slice(0, 800).map((c) => `<a class="link ${c.dynamic ? "" : "muted"}" data-wcl="${esc(c.name)}">${esc(c.name)}</a>`).join("")}</div>`;
      $("#wmicls").querySelectorAll("[data-wns]").forEach((a) => a.onclick = () => browse(a.dataset.wns));
      $("#wmicls").querySelectorAll("[data-wcl]").forEach((a) => a.onclick = async () => {
        $("#wmiinst").innerHTML = asking();
        try {
          const r = await api(hostApi(`wmi?ns=${encodeURIComponent(d.namespace)}&cls=${encodeURIComponent(a.dataset.wcl)}`));
          $("#wmiinst").innerHTML = `<h3>${esc(r.class)}</h3><p class="muted small">${r.rows.length} instance(s)${r.methods.length ? ` · methods: ${esc(r.methods.join(", "))}` : ""}</p><div id="wmirows"></div>
            <details><summary class="muted small">Properties (${r.properties.length})</summary><div id="wmiprops"></div></details>`;
          wmiTable($("#wmirows"), r.rows);
          table($("#wmiprops"), r.properties, ["name", "type", "key"], { cell: { key: (v) => (v ? "key" : "") } });
          form.ns.value = r.namespace;
          if (!form.query.value.trim()) form.query.value = `SELECT * FROM ${r.class}`;
        } catch (e) { toolErr($("#wmiinst"), e); }
      });
    };
    $("#wmifilter").oninput = draw;
    draw();
  };
  browse(wmiNs);
}

// ------------------------------------------------------------ more live tabs: performance, event logs, tasks & startup, shares & variables, network, devices
const view = (name, q = {}) => api(hostApi(`view/${name}?${new URLSearchParams(q)}`));
async function pcChange(kind, op, args, q, after) {
  if (q && !(await confirmBox(q))) return;
  try { const r = await post(hostApi("change"), { kind, op, args }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
  after && after();
}
const localTime = (v) => esc(v ? fmtDate(utcLocal(v)) : "");
let perfTimer;
async function loadPerf(el, again = false) {
  clearTimeout(perfTimer);
  if (!again) el.innerHTML = `<div class="toolbar"><label class="chk muted"><input type="checkbox" id="perfauto" checked> Refresh every 10 s while this tab is open</label></div><div id="perfbody">${asking()}</div>`;
  const host = current;
  let d;
  try { d = await view("performance"); } catch (e) { return toolErr($("#perfbody"), e); }
  if (current !== host || !$("#perfbody")) return;
  const used = d.mem_total_mb - d.mem_free_mb, memPct = d.mem_total_mb ? Math.round(used * 100 / d.mem_total_mb) : 0;
  const bar = (pct, label) => `<div class="perfbar"><div class="perffill ${pct > 90 ? "bad" : pct > 75 ? "warn" : ""}" style="width:${Math.min(100, pct)}%"></div><span>${label}</span></div>`;
  $("#perfbody").innerHTML = `<div class="perfgrid">
      <div><h3>CPU</h3>${bar(d.cpu_pct, `${d.cpu_pct}%`)}</div>
      <div><h3>Memory</h3>${bar(memPct, `${memPct}% · ${(used / 1024).toFixed(1)} of ${(d.mem_total_mb / 1024).toFixed(1)} GB`)}</div>
      <div><h3>Disk activity</h3>${d.disk_busy_pct == null ? `<span class="muted">n/a</span>` : bar(d.disk_busy_pct, `${d.disk_busy_pct}% busy · queue ${d.disk_queue}`)}</div>
      <div><h3>Up</h3><b>${d.uptime_h} h</b> · ${d.processes} processes</div></div>
    <h2>Drives</h2>${d.disks.map((x) => { const p = x.size_gb ? Math.round((x.size_gb - x.free_gb) * 100 / x.size_gb) : 0; return `<div class="perfrow"><b>${esc(x.drive)}</b> ${bar(p, `${x.free_gb} GB free of ${x.size_gb} GB`)}</div>`; }).join("")}
    <h2>Busiest processes</h2><div id="perftop"></div><h2>Network</h2><div id="perfnet"></div>
    <p class="muted small">Updated ${new Date().toLocaleTimeString()}</p>`;
  table($("#perftop"), d.top, ["name", "pid", "cpu_pct", "mem_mb"], { labels: { cpu_pct: "CPU %", mem_mb: "private MB" } });
  table($("#perfnet"), d.net, ["name", "in_kbps", "out_kbps"], { labels: { in_kbps: "in (kbit/s)", out_kbps: "out (kbit/s)" } });
  if ($("#perfauto")?.checked) perfTimer = setTimeout(() => {
    if ($("#assettabs .active")?.dataset.atab === "perf" && document.querySelector(".tab.active")?.id === "asset" && current === host) loadPerf(el, true);
  }, 10000);
}

let evq = { log: "System", levels: "critical,error,warning", hours: 24, source: "", id: "", text: "", max: 500 };
async function loadEvents(el) {
  el.innerHTML = `<form id="evform" class="toolbar wrap">
      <label class="muted">Log <input name="log" list="evlogs" value="${esc(evq.log)}"></label><datalist id="evlogs"><option>System</option><option>Application</option><option>Security</option><option>Setup</option></datalist>
      <label class="muted">Levels <select name="levels"><option value="critical,error">Critical and errors</option><option value="critical,error,warning">Errors and warnings</option>
        <option value="">Everything</option><option value="information">Information only</option></select></label>
      <label class="muted">Last <select name="hours"><option value="1">hour</option><option value="24">24 hours</option><option value="168">7 days</option><option value="720">30 days</option></select></label>
      <input name="source" placeholder="Source" value="${esc(evq.source)}" size="14"><input name="id" placeholder="Event ID" value="${esc(evq.id)}" size="7">
      <input name="text" placeholder="Text in message" value="${esc(evq.text)}" size="16"><button type="submit">Show</button>
      <a class="link small" id="evall">All logs on this PC…</a></form><div id="evt">${asking()}</div>`;
  const f = $("#evform");
  f.levels.value = evq.levels; f.hours.value = String(evq.hours);
  f.onsubmit = (e) => { e.preventDefault(); evq = { ...evq, log: f.log.value.trim() || "System", levels: f.levels.value, hours: +f.hours.value, source: f.source.value.trim(), id: f.id.value.trim(), text: f.text.value.trim() }; loadEvents(el); };
  $("#evall").onclick = async () => {
    try { const logs = await view("eventlogs"); $("#evlogs").innerHTML = logs.map((l) => `<option value="${esc(l.name)}">${l.records} events</option>`).join(""); toast(`${logs.length} logs with events: pick one in the Log box.`); }
    catch (er) { toast(errText(er), true); }
  };
  let rows;
  try { rows = await view("events", evq); } catch (e) { return toolErr($("#evt"), e); }
  const LV = { 1: "bad", 2: "bad", 3: "warn" };
  table($("#evt"), rows, ["time", "level", "source", "id", "message"], {
    cell: { time: localTime, level: (v, r) => `<span class="pill ${LV[r.level_n] || "mute"}">${esc(v || "")}</span>`,
      source: (v) => `<a class="link" data-evsrc="${esc(v)}">${esc(v)}</a>`, id: (v) => `<a class="link" data-evid="${v}">${v}</a>`,
      message: (v) => `<span class="longtext small" title="${esc(v)}">${esc(String(v || "").split("\n")[0].slice(0, 300))}</span>` },
    rowClick: (r) => formModal(`<h3>${esc(r.source)} · event ${r.id}</h3><p class="muted">${esc(fmtDate(utcLocal(r.time)))} · ${esc(r.level)}${r.user ? ` · ${esc(r.user)}` : ""}</p><pre class="code small">${esc(r.message)}</pre>`, true),
    rowTitle: "Show the whole message" });
  $("#evt").addEventListener("click", (e) => {
    const s = e.target.closest("[data-evsrc]"), i = e.target.closest("[data-evid]");
    if (s) { e.stopPropagation(); evq.source = s.dataset.evsrc; loadEvents(el); }
    if (i) { e.stopPropagation(); evq.id = i.dataset.evid; loadEvents(el); }
  }, true);
}

let tasksAll = false;
async function loadTasks(el) {
  el.innerHTML = `<h2>Scheduled tasks</h2><div class="toolbar"><input id="tkf" placeholder="Filter tasks"><label class="chk muted"><input type="checkbox" id="tkall" ${tasksAll ? "checked" : ""}> Include Windows' own tasks</label>
    <button class="ghost" id="tkref">Refresh</button></div><div id="tkt">${asking()}</div>
    <h2>Startup programs</h2><p class="muted small">Run keys (all users, and each signed-in user) and Startup folders. Removing a registry entry logs its command in History; a removed shortcut is kept in ProgramData\\NetInventory\\startup-removed.</p><div id="sut"></div>`;
  $("#tkref").onclick = () => loadTasks(el);
  $("#tkall").onchange = (e) => { tasksAll = e.target.checked; loadTasks(el); };
  const again = () => loadTasks(el);
  view("tasks", tasksAll ? { all: 1 } : {}).then((rows) => {
    table($("#tkt"), rows.map((r) => ({ ...r, act: r.name })), ["path", "name", "state", "runs_as", "triggers", "last_run", "last_result", "next_run", "action", "act"], { filterEl: $("#tkf"),
      labels: { last_result: "result", act: "" },
      cell: { last_run: localTime, next_run: localTime, state: (v) => `<span class="pill ${v === "Ready" ? "good" : v === "Running" ? "warn" : "mute"}">${esc(v)}</span>`,
        last_result: (v) => `<span class="${v && v !== "0x0" && v !== "0x41301" && v !== "0x41303" ? "pill bad" : "muted small"}">${esc(v)}</span>`,
        action: (v) => `<span class="small muted longtext">${esc(v)}</span>`,
        act: (n, r) => [`<a class="link" data-tk="run">Run</a>`, r.state === "Running" && `<a class="link" data-tk="end">End</a>`,
          r.state === "Disabled" ? `<a class="link" data-tk="enable">Enable</a>` : `<a class="link" data-tk="disable">Disable</a>`].filter(Boolean)
          .map((x) => x.replace("<a ", `<a data-p="${esc(r.path)}" data-n="${esc(n)}" `)).join(" &nbsp; ") } });
    $("#tkt").onclick = (e) => {
      const a = e.target.closest("[data-tk]"); if (!a) return;
      pcChange("task", a.dataset.tk, { path: a.dataset.p, name: a.dataset.n }, `${a.dataset.tk[0].toUpperCase() + a.dataset.tk.slice(1)} the task ${a.dataset.p}${a.dataset.n} on ${current}?`, again);
    };
  }).catch((e) => toolErr($("#tkt"), e));
  view("startup").then((rows) => {
    table($("#sut"), rows.map((r, i) => ({ ...r, act: i })), ["name", "where", "command", "act"], {
      labels: { where: "for", act: "" }, cell: { command: (v) => `<span class="small code longtext">${esc(v)}</span>`, act: () => `<a class="link" data-su>Remove</a>` } });
    $("#sut").querySelectorAll("[data-su]").forEach((a, i) => a.onclick = () => {
      const r = rows[i];
      pcChange("startup", "remove", { name: r.name, kind: r.kind, location: r.location }, `Stop ${r.name} from starting at sign-in (${r.where}) on ${current}?`, again);
    });
  }).catch((e) => toolErr($("#sut"), e));
}

async function loadShares(el) {
  el.innerHTML = `<h2>Shared folders</h2><div class="toolbar"><button id="shadd">Share a folder</button><button class="ghost" id="shref">Refresh</button></div><div id="sht">${asking()}</div>
    <h2>Environment variables</h2><div class="toolbar"><input id="evf" placeholder="Filter variables"><button id="envadd">New system variable</button></div><div id="envt"></div>`;
  const again = () => loadShares(el);
  $("#shref").onclick = again;
  $("#shadd").onclick = async () => {
    const f = await formModal(`<h3>Share a folder on ${esc(current)}</h3><label>Folder <input name="path" placeholder="D:\\Shares\\Scans" required></label>
      <label>Share name <input name="name" required></label><label>Description <input name="desc"></label>
      <label>Who gets access <input name="account" value="Everyone" required></label>
      <label>Access <select name="access"><option>Read</option><option>Change</option><option>Full</option></select></label>
      <p class="muted small">This sets the share permission; the folder's NTFS permissions still apply. A missing folder is created.</p>`);
    if (f) pcChange("share", "add", f, null, again);
  };
  view("shares").then((rows) => {
    table($("#sht"), rows.map((r) => ({ ...r, act: r.name })), ["name", "path", "description", "access", "act"], { labels: { access: "share permissions", act: "" },
      cell: { name: (v, r) => esc(v) + (r.special ? ` <span class="pill mute small">admin</span>` : ""), access: (v) => `<span class="small">${esc(v)}</span>`,
        act: (n, r) => (r.special ? "" : `<a class="link" data-shrm="${esc(n)}">Stop sharing</a>`) } });
    $("#sht").querySelectorAll("[data-shrm]").forEach((a) => a.onclick = () => pcChange("share", "remove", { name: a.dataset.shrm }, `Stop sharing ${a.dataset.shrm} on ${current}? Anyone using it is disconnected; the files stay.`, again));
  }).catch((e) => toolErr($("#sht"), e));
  const envEdit = async (r = {}) => {
    const f = await formModal(`<h3>${r.name ? `Edit ${esc(r.name)}` : "New system variable"}${r.user ? ` for ${esc(r.user)}` : ""}</h3>
      <label>Name <input name="name" value="${esc(r.name || "")}" ${r.name ? "readonly" : ""} required></label>
      <label>Value <textarea name="value" class="code" rows="3" spellcheck="false">${esc(r.value || "")}</textarea></label>
      <p class="muted small">New programs see it right away; signed-in users get it at their next sign-in. The old value goes to History.</p>`, true);
    if (f) pcChange("env", "set", { name: f.name, value: f.value, sid: r.sid || "" }, null, again);
  };
  $("#envadd").onclick = () => envEdit();
  view("env").then((rows) => {
    table($("#envt"), rows.map((r, i) => ({ ...r, act: i })), ["scope", "user", "name", "value", "act"], { filterEl: $("#evf"),
      labels: { act: "" }, cell: { value: (v) => `<span class="small code longtext">${esc(v)}</span>`, act: () => `<a class="link" data-enved>Edit</a> &nbsp; <a class="link" data-envdel>Delete</a>` } });
    $("#envt").onclick = (e) => {
      const a = e.target.closest("[data-enved],[data-envdel]"); if (!a) return;
      const tr = a.closest("tr"), r = rows.find((x) => x.name === tr.children[2].textContent && (x.user || "") === tr.children[1].textContent);
      if (!r) return;
      if (a.hasAttribute("data-enved")) envEdit(r);
      else pcChange("env", "delete", { name: r.name, sid: r.sid }, `Delete the ${r.scope.toLowerCase()} variable ${r.name}${r.user ? ` of ${r.user}` : ""} on ${current}?`, again);
    };
  }).catch((e) => toolErr($("#envt"), e));
}

async function loadNetwork(el) {
  el.innerHTML = `<div class="toolbar"><button class="ghost" data-net="flushdns">Flush DNS cache</button><button class="ghost" data-net="registerdns">Register in DNS</button>
    <button class="ghost" data-net="renew">Release and renew DHCP</button><button class="ghost" data-net="gpupdate">Group Policy update</button><button class="ghost" id="netref">Refresh</button></div>
    <h2>Adapters</h2><div id="nat">${asking()}</div><h2>Connections and listening ports</h2><div class="toolbar"><input id="ncf" placeholder="Filter by address, port or program">
    <label class="chk muted"><input type="checkbox" id="nclisten"> Listening only</label></div><div id="nct"></div>`;
  $("#netref").onclick = () => loadNetwork(el);
  const asks = { flushdns: `Clear the DNS cache on ${current}?`, registerdns: `Re-register ${current} in DNS?`,
    renew: `Release and renew the DHCP lease on ${current}? It drops off the network for a few seconds (and may get a new IP).`, gpupdate: `Run gpupdate /force on ${current}? Takes up to a minute and a half.` };
  el.querySelectorAll("[data-net]").forEach((b) => b.onclick = () => pcChange("net", b.dataset.net, {}, asks[b.dataset.net]));
  view("network").then((rows) => table($("#nat"), rows, ["name", "status", "speed", "ip", "gateway", "dns", "dhcp", "suffix", "mac", "description"], {
    cell: { status: (v) => `<span class="pill ${v === "Up" ? "good" : "mute"}">${esc(v)}</span>`, dhcp: (v) => (v ? "DHCP" : v === false ? "static" : ""),
      description: (v) => `<span class="small muted">${esc(v)}</span>` } })).catch((e) => toolErr($("#nat"), e));
  let conns = [];
  const draw = () => table($("#nct"), conns.filter((c) => !$("#nclisten").checked || /listen/i.test(c.state)), ["proto", "local", "remote", "state", "process", "pid"], { filterEl: $("#ncf") });
  $("#nclisten").onchange = draw;
  view("connections").then((rows) => { conns = rows; draw(); }).catch((e) => toolErr($("#nct"), e));
}

async function loadDevices(el) {
  el.innerHTML = `<div class="toolbar"><input id="dvf" placeholder="Filter devices"><label class="chk muted"><input type="checkbox" id="dvprob"> Problems only</label><button class="ghost" id="dvref">Refresh</button></div><div id="dvt">${asking()}</div>`;
  $("#dvref").onclick = () => loadDevices(el);
  let rows;
  try { rows = await view("devices"); } catch (e) { return toolErr($("#dvt"), e); }
  rows.sort((a, b) => (b.problem > 0) - (a.problem > 0) || String(a.class).localeCompare(String(b.class)) || String(a.name).localeCompare(String(b.name)));
  const draw = () => table($("#dvt"), rows.filter((r) => !$("#dvprob").checked || r.problem > 0), ["class", "name", "status", "manufacturer", "driver", "driver_date", "provider"], { filterEl: $("#dvf"),
    labels: { driver: "driver version" }, cell: { status: (v, r) => r.problem > 0 ? `<span class="pill bad" title="Device Manager error code ${r.problem}">${esc(v || "problem")} (code ${r.problem})</span>` : `<span class="muted small">${esc(v)}</span>` } });
  $("#dvprob").onchange = draw;
  draw();
}

// ------------------------------------------------------------ remote files: browse, view, download, upload (remote.py)
let filePath = "C:\\Users";
const fmtSize = (n) => (n == null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`);
const joinPath = (a, b) => `${a.replace(/\\$/, "")}\\${b}`;
const TEXT_EXT = /^\.(txt|log|ini|cfg|conf|xml|json|csv|ps1|psm1|bat|cmd|reg|htm|html|md|yml|yaml|config|inf|vbs|js|tmp)$/i;
async function loadFiles(el) {
  const host = current;
  el.innerHTML = `<div class="toolbar wrap"><select id="fdrive"></select><input id="fpath" class="wide" value="${esc(filePath)}" spellcheck="false"><button id="fgo">Open</button>
    <button class="ghost" id="fup">Up</button><button class="ghost" id="fmk">New folder</button>
    <label class="btnlike ghost">Upload files<input type="file" id="fupload" multiple hidden></label><button class="ghost" id="fref">Refresh</button></div>
    <div id="fxfer"></div><div id="ftable">${asking()}</div>`;
  const go = (p) => { filePath = p; loadFiles(el); };
  $("#fgo").onclick = () => go($("#fpath").value.trim());
  $("#fpath").onkeydown = (e) => { if (e.key === "Enter") go($("#fpath").value.trim()); };
  $("#fref").onclick = () => go(filePath);
  $("#fup").onclick = () => { const i = filePath.replace(/\\$/, "").lastIndexOf("\\"); if (i >= 2) go(i === 2 ? filePath.slice(0, 3) : filePath.slice(0, i)); };
  const op = async (body, q) => {
    if (q && !(await confirmBox(q))) return;
    try { const r = await post(hostApi("files"), body); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    if (current === host) go(filePath);
  };
  $("#fmk").onclick = async () => { const n = await ask(`New folder in ${filePath}`); if (n) op({ op: "mkdir", path: filePath, name: n.trim() }); };
  let d;
  try { d = await api(hostApi(`files?path=${encodeURIComponent(filePath)}`)); } catch (e) { return toolErr($("#ftable"), e); }
  filePath = d.path; $("#fpath").value = d.path;
  $("#fdrive").innerHTML = d.drives.map((x) => `<option value="${esc(x.name)}" ${d.path.toUpperCase().startsWith(x.name.toUpperCase()) ? "selected" : ""}>${esc(x.name)} (${x.free_gb} GB free)</option>`).join("");
  $("#fdrive").onchange = (e) => go(e.target.value);
  $("#fupload").onchange = (e) => uploadFiles([...e.target.files], d.path, d.max_mb, () => current === host && go(filePath));
  const rows = d.items.sort((a, b) => (b.dir - a.dir) || a.name.localeCompare(b.name)).map((x) => ({ ...x, act: x.name }));
  table($("#ftable"), rows, ["name", "size", "modified", "act"], {
    labels: { act: "" },
    cell: { name: (v, r) => r.dir ? `<a class="link" data-fdir="${esc(v)}">📁 ${esc(v)}</a>` : `<span class="${r.hidden ? "muted" : ""}">${esc(v)}</span>`,
      size: (v) => esc(fmtSize(v)), modified: localTime,
      act: (n, r) => [!r.dir && TEXT_EXT.test(r.ext || "") && `<a class="link" data-fview="${esc(n)}">View</a>`,
        !r.dir && (r.size <= d.max_mb * 1048576 ? `<a class="link" data-fdl="${esc(n)}">Download</a>` : `<span class="muted small" title="Over ${d.max_mb} MB">too big</span>`),
        `<a class="link" data-fren="${esc(n)}">Rename</a>`, `<a class="link" data-fdel="${esc(n)}" data-isdir="${r.dir ? 1 : ""}">Delete</a>`].filter(Boolean).join(" &nbsp; ") } });
  const t = $("#ftable");
  t.querySelectorAll("[data-fdir]").forEach((a) => a.onclick = () => go(joinPath(d.path, a.dataset.fdir)));
  t.querySelectorAll("[data-fdl]").forEach((a) => a.onclick = () => {
    toast(`Copying ${a.dataset.fdl} from ${host}… The download starts when it has arrived (large files take a while).`);
    location.href = hostApi(`files/download?path=${encodeURIComponent(joinPath(d.path, a.dataset.fdl))}`);
  });
  t.querySelectorAll("[data-fview]").forEach((a) => a.onclick = () => viewFile(joinPath(d.path, a.dataset.fview)));
  t.querySelectorAll("[data-fren]").forEach((a) => a.onclick = async () => {
    const f = await formModal(`<h3>Rename ${esc(a.dataset.fren)}</h3><label>New name <input name="n" value="${esc(a.dataset.fren)}"></label>`);
    if (f && f.n.trim() && f.n.trim() !== a.dataset.fren) op({ op: "rename", path: joinPath(d.path, a.dataset.fren), name: f.n.trim() });
  });
  t.querySelectorAll("[data-fdel]").forEach((a) => a.onclick = () => op({ op: "delete", path: joinPath(d.path, a.dataset.fdel) },
    `Delete ${a.dataset.isdir ? "the folder" : ""} ${joinPath(d.path, a.dataset.fdel)}${a.dataset.isdir ? " and everything in it" : ""} on ${host}? It doesn't go to the Recycle Bin.`));
}
async function viewFile(path, tail = true) {
  let r;
  try { r = await api(hostApi(`files/text?path=${encodeURIComponent(path)}&tail=${tail}`)); } catch (e) { return toast(errText(e), true); }
  const note = r.binary ? "This looks like a binary file; download it instead." : r.shown < r.size ? `Showing the ${r.tail ? "last" : "first"} ${fmtSize(r.shown)} of ${fmtSize(r.size)}.` : fmtSize(r.size);
  formModal(`<h3>${esc(path)}</h3><p class="muted small">${esc(note)}</p>${r.binary ? "" : `<pre class="code small" style="max-height:60vh">${esc(r.text)}</pre>`}`, true,
    (form) => { const pre = form.querySelector("pre"); if (pre && r.tail) pre.scrollTop = pre.scrollHeight; });
}
function uploadFiles(list, folder, maxMb, done) {
  const box = $("#fxfer");
  let left = list.length;
  for (const f of list) {
    const row = document.createElement("div"); row.className = "xfer small";
    if (f.size > maxMb * 1048576) { row.innerHTML = `<span class="pill bad">too big</span> ${esc(f.name)} is ${fmtSize(f.size)} (limit ${maxMb} MB)`; box.appendChild(row); if (!--left) done(); continue; }
    row.innerHTML = `<span class="pill warn">uploading</span> ${esc(f.name)} <progress max="100" value="0"></progress> <span class="muted"></span>`;
    box.appendChild(row);
    const x = new XMLHttpRequest();
    x.open("PUT", hostApi(`files/upload?path=${encodeURIComponent(folder)}&name=${encodeURIComponent(f.name)}`));
    x.upload.onprogress = (e) => { if (e.lengthComputable) { row.querySelector("progress").value = Math.round(e.loaded * 100 / e.total); if (e.loaded === e.total) row.querySelector(".muted").textContent = "sending to the PC…"; } };
    x.onload = () => {
      let r; try { r = JSON.parse(x.responseText); } catch { r = { ok: false, output: x.responseText }; }
      const ok = x.status < 300 && r.ok;
      row.innerHTML = `<span class="pill ${ok ? "good" : "bad"}">${ok ? "done" : "failed"}</span> ${esc(f.name)}: ${esc(r.output || r.detail || "")}`;
      if (!--left) done();
    };
    x.onerror = () => { row.innerHTML = `<span class="pill bad">failed</span> ${esc(f.name)}: connection lost`; if (!--left) done(); };
    x.send(f);
  }
}

// ------------------------------------------------------------ security: BitLocker, TPM, firewall, Defender; group policy results
const secYN = (v, good = true) => (v == null ? `<span class="pill mute">unknown</span>` : `<span class="pill ${!!v === good ? "good" : "bad"}">${v ? "yes" : "no"}</span>`);
async function loadSecurity(el) {
  el.innerHTML = `<div class="toolbar wrap"><button class="ghost" data-def="quickscan">Defender quick scan</button><button class="ghost" data-def="fullscan">Defender full scan</button>
    <button class="ghost" data-def="signatures">Update Defender signatures</button><button class="ghost" id="blkeys">Show BitLocker recovery keys (from AD)</button>
    <button class="ghost" id="secref">Refresh</button></div><div id="blk"></div><div id="secbody">${asking()}</div>
    <h2>Group Policy results</h2><div class="toolbar"><button class="ghost" id="gprun">Show applied policies (gpresult)</button><button class="ghost" id="gpupd">Group Policy update</button></div><div id="gpout"></div>`;
  $("#secref").onclick = () => loadSecurity(el);
  el.querySelectorAll("[data-def]").forEach((b) => b.onclick = () => pcChange("defender", b.dataset.def, {},
    { quickscan: `Start a Defender quick scan on ${current}?`, fullscan: `Start a Defender full scan on ${current}? It slows the PC for an hour or more.`, signatures: `Update Defender signatures on ${current}?` }[b.dataset.def]));
  $("#gpupd").onclick = () => pcChange("net", "gpupdate", {}, `Run gpupdate /force on ${current}?`);
  $("#gprun").onclick = async () => {
    $("#gpout").innerHTML = asking();
    try { const r = await view("gpresult"); $("#gpout").innerHTML = `<h3>Computer</h3><pre class="code small">${esc(r.computer)}</pre>${r.signed_in ? `<h3>User ${esc(r.signed_in)}</h3><pre class="code small">${esc(r.user)}</pre>` : `<p class="muted">Nobody is signed in, so there are no user policies to show.</p>`}`; }
    catch (e) { toolErr($("#gpout"), e); }
  };
  $("#blkeys").onclick = async () => {
    if (!(await confirmBox(`Show the BitLocker recovery keys of ${current} stored in Active Directory? This is written to the audit log.`))) return;
    try {
      const keys = await api(hostApi("bitlocker-keys"));
      $("#blk").innerHTML = `<h2>BitLocker recovery keys in AD</h2><div id="blkt"></div>`;
      if (!keys.length) $("#blkt").innerHTML = `<p class="muted">No recovery keys are stored in AD for this computer (BitLocker off, or keys not backed up to AD).</p>`;
      else table($("#blkt"), keys, ["created", "key_id", "password"], { labels: { key_id: "key ID (first part shown on the PC's recovery screen)", password: "recovery password" },
        cell: { password: (v) => (v ? `<b class="code">${esc(v)}</b>` : `<span class="pill bad">no permission to read it</span>`) } });
    } catch (e) { toast(errText(e), true); }
  };
  let d;
  try { d = await view("security"); } catch (e) { return toolErr($("#secbody"), e); }
  const df = d.defender;
  $("#secbody").innerHTML = `<div class="perfgrid">
      <div><h3>TPM</h3>${d.tpm ? `present ${secYN(d.tpm.present)} ready ${secYN(d.tpm.ready)}` : `<span class="muted">not found</span>`}</div>
      <div><h3>Secure Boot</h3>${secYN(d.secure_boot)}</div><div><h3>UAC</h3>${secYN(d.uac === 1)}</div>
      <div><h3>Network</h3><span class="small">${esc(d.active_profile || "")}</span></div></div>
    <h2>BitLocker</h2><div id="secbl"></div><h2>Firewall</h2><div id="secfw"></div>
    <h2>Microsoft Defender</h2>${df ? `<div class="perfgrid"><div>Running ${secYN(df.running)} · real-time ${secYN(df.realtime)} · tamper protection ${secYN(df.tamper)}</div>
      <div>Mode <b>${esc(df.mode)}</b> · signatures ${esc(df.signature)} <span class="pill ${df.signature_age_days > 3 ? "warn" : "good"}">${df.signature_age_days} day(s) old</span></div>
      <div>Last quick scan ${localTime(df.quick_scan) || "never"} · full scan ${localTime(df.full_scan) || "never"}</div></div><h3>Recent detections</h3><div id="secthr"></div>`
      : `<p class="muted">Defender isn't available on this PC.</p>`}
    <h2>Antivirus registered with Windows</h2><div id="secav"></div>`;
  table($("#secbl"), d.bitlocker, ["volume", "status", "protection", "percent", "method", "protectors"], { labels: { percent: "encrypted %" },
    cell: { protection: (v) => `<span class="pill ${v === "On" ? "good" : "bad"}">${esc(v)}</span>` } });
  table($("#secfw"), d.firewall, ["profile", "enabled", "inbound", "outbound"], { cell: { enabled: (v) => secYN(v) } });
  if (df) table($("#secthr"), df.threats || [], ["time", "id", "resources", "action"], { cell: { time: localTime, action: (v) => (v ? "handled" : `<span class="pill bad">not handled</span>`) } });
  table($("#secav"), d.antivirus, ["name", "state"]);
}

// ------------------------------------------------------------ AD computer tools (LDAP with the saved Windows credential; rename over WinRM)
const cnOf = (dn) => String(dn || "").split(",")[0].replace(/^\w+=/, "");
async function loadAdTab(el) {
  const host = current;
  el.innerHTML = `<div class="toolbar wrap"><button class="ghost" data-adop="description">Edit description</button><button class="ghost" data-adop="location">Edit location</button>
    <button class="ghost" data-adop="move">Move to another OU</button><button class="ghost" data-adop="add_group">Add to a group</button>
    <button class="ghost" data-adop="toggle">Enable / disable</button><button class="ghost" data-adop="rename">Rename computer</button></div><div id="adbody">${asking()}</div>`;
  let d;
  const doOp = async (op, value, q) => {
    if (q && !(await confirmBox(q))) return;
    try { const r = await post(hostApi("ad"), { op, value }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
    if (current === host) loadAdTab(el);
  };
  el.querySelectorAll("[data-adop]").forEach((b) => b.onclick = async () => {
    const op = b.dataset.adop;
    if (!d) return toast("Still reading AD…", true);
    if (op === "description" || op === "location") {
      const f = await formModal(`<h3>${op === "description" ? "Description" : "Location"} of ${esc(host)} in AD</h3><label>${op} <input name="v" value="${esc(d[op])}" maxlength="1024"></label>`);
      if (f) doOp(op, f.v);
    } else if (op === "toggle") {
      doOp(d.enabled ? "disable" : "enable", "", d.enabled ? `Disable the computer account ${host} in AD? It can't sign in to the domain until enabled again (users can't log on to it with domain accounts).` : `Enable the computer account ${host} in AD?`);
    } else if (op === "rename") {
      const f = await formModal(`<h3>Rename ${esc(host)}</h3><label>New name <input name="v" maxlength="15" pattern="[A-Za-z0-9-]{1,15}" required></label>
        <p class="muted small">Renamed on the PC and in AD with the saved Windows credential. It takes effect at the next restart; the PC isn't restarted for you.</p>`);
      if (f) doOp("rename", f.v.trim(), `Rename ${host} to ${f.v.trim().toUpperCase()}?`);
    } else if (op === "move") {
      let ous;
      try { ous = await api(hostApi("ad/ous")); } catch (e) { return toast(errText(e), true); }
      const f = await formModal(`<h3>Move ${esc(host)} to another OU</h3><input id="oufilter" placeholder="Filter OUs">
        <label>Target <select name="ou" size="12" required>${ous.map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join("")}</select></label>
        <p class="muted small">Now in ${esc(d.dn.split(",").slice(1).join(","))}. Group Policy from the new OU applies at the next refresh.</p>`, true,
        (form) => { form.querySelector("#oufilter").oninput = (e) => { const q = e.target.value.toLowerCase(); form.ou.querySelectorAll("option").forEach((o) => o.hidden = !o.value.toLowerCase().includes(q)); }; });
      if (f && f.ou) doOp("move", f.ou, `Move ${host} to ${f.ou}?`);
    } else if (op === "add_group") {
      const f = await formModal(`<h3>Add ${esc(host)} to a group</h3><div class="toolbar"><input id="grpq" placeholder="Group name"><button type="button" id="grpgo" class="ghost">Search</button></div>
        <label>Group <select name="g" size="10" required></select></label>`, true, (form) => {
        const search = async () => {
          try { const gs = await api(hostApi(`ad/groups?q=${encodeURIComponent(form.querySelector("#grpq").value)}`)); form.g.innerHTML = gs.map((g) => `<option value="${esc(g.dn)}" title="${esc(g.description)}">${esc(g.name)}</option>`).join(""); }
          catch (e) { toast(errText(e), true); }
        };
        form.querySelector("#grpgo").onclick = search;
        form.querySelector("#grpq").onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); search(); } };
      });
      if (f && f.g) doOp("add_group", f.g, `Add ${host} to ${cnOf(f.g)}? It applies after the PC restarts (or renews its Kerberos ticket).`);
    }
  });
  try { d = await api(hostApi("ad")); } catch (e) { return toolErr($("#adbody"), e); }
  $("#adbody").innerHTML = `<div class="kv">${kvRow("Distinguished name", `<span class="small code">${esc(d.dn)}</span>`)}${kvRow("Account", `<span class="pill ${d.enabled ? "good" : "bad"}">${d.enabled ? "enabled" : "disabled"}</span>`)}
    ${kvRow("Description", esc(d.description) || `<span class="muted">none</span>`)}${kvRow("Location", esc(d.location) || `<span class="muted">none</span>`)}${kvRow("Managed by", esc(cnOf(d.managed_by)))}</div>
    <h2>Member of</h2><div id="adgrp"></div><p class="muted small">Read live from AD with the saved Windows credential. Every change is audit-logged and kept in History.</p>`;
  table($("#adgrp"), d.groups.map((g) => ({ name: cnOf(g), dn: g, act: g })), ["name", "dn", "act"], { labels: { act: "" },
    cell: { dn: (v) => `<span class="small muted">${esc(v)}</span>`, act: (g) => `<a class="link" data-rmgrp="${esc(g)}">Remove</a>` } });
  $("#adgrp").querySelectorAll("[data-rmgrp]").forEach((a) => a.onclick = () => doOp("remove_group", a.dataset.rmgrp, `Remove ${host} from ${cnOf(a.dataset.rmgrp)}?`));
}

// ------------------------------------------------------------ configure many PCs at once (remote.BULK through the deployment queue)
const BULK_TOOLS = {
  power: ["Power", `<label>Action <select name="power_op"><option value="restart">Restart</option><option value="shutdown">Shut down</option><option value="abort">Cancel pending shutdown/restart</option>
      <option value="hibernate">Hibernate</option><option value="sleep">Sleep</option><option value="lock">Lock screen</option><option value="logoff_all">Log off everyone</option></select></label>
    <label>Delay (restart/shut down) <select name="power_min"><option value="0">Now</option><option value="5" selected>5 minutes</option><option value="15">15 minutes</option><option value="60">1 hour</option></select></label>
    <label>Notice <input name="power_msg" value="Your IT department is restarting this computer. Please save your work."></label>`,
    (f) => ({ op: f.power_op, minutes: +f.power_min, message: f.power_msg })],
  message: ["Pop-up message", `<label>Title <input name="msg_title" value="Message from IT"></label><label>Message <textarea name="msg_text" rows="3"></textarea></label>
    <label>Stays for <select name="msg_secs"><option value="300">5 minutes</option><option value="3600">1 hour</option><option value="86400">until closed</option></select></label>`,
    (f) => ({ title: f.msg_title, text: f.msg_text, seconds: +f.msg_secs })],
  windows_updates: ["Install Windows updates", WU_AFTER_FIELD, (f) => f.after],
  service: ["Service", `<label>Service name (short name, e.g. Spooler) <input name="svc_name"></label><label>Action <select name="svc_act">${SVC_ACT.map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></label>`,
    (f) => ({ name: f.svc_name.trim(), action: f.svc_act })],
  registry: ["Registry value", `<label>Change <select name="reg_op"><option value="set">Set a value</option><option value="delete_value">Delete a value</option></select></label>
    <label>Key <input name="reg_path" placeholder="HKLM\\SOFTWARE\\Vendor\\App"></label><label>Value name <input name="reg_name" placeholder="empty = (Default)"></label>
    <label>Type <select name="reg_kind">${Object.entries(REG_KIND).map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></label><label>Data <input name="reg_data"></label>`,
    (f) => ({ op: f.reg_op, path: f.reg_path.trim(), name: f.reg_name, kind: f.reg_kind, data: f.reg_data })],
  admin: ["Local Administrators", `<label>Change <select name="adm_op"><option value="add_admin">Add to Administrators</option><option value="remove_admin">Remove from Administrators</option></select></label>
    <label>Account (DOMAIN\\name) <input name="adm_name"></label>`, (f) => ({ op: f.adm_op, name: f.adm_name.trim() })],
  printer: ["Printer for every user", `<label>Change <select name="prn_op"><option value="add">Add</option><option value="remove">Remove</option></select></label>
    <label>Shared printer (\\\\server\\printer) <input name="prn_name"></label>`, (f) => ({ op: f.prn_op, name: f.prn_name.trim() })],
  env: ["System environment variable", `<label>Name <input name="env_name"></label><label>Value <input name="env_value"></label>`, (f) => ({ name: f.env_name.trim(), value: f.env_value })],
  net: ["Network / policy", `<label>Action <select name="net_op"><option value="gpupdate">Group Policy update</option><option value="flushdns">Flush DNS cache</option><option value="registerdns">Register in DNS</option></select></label>`,
    (f) => ({ op: f.net_op })],
  defender: ["Microsoft Defender", `<label>Action <select name="def_op"><option value="signatures">Update signatures</option><option value="quickscan">Quick scan</option><option value="fullscan">Full scan</option></select></label>`,
    (f) => ({ op: f.def_op })],
  ad: ["Active Directory", `<label>Change <select name="ad_op"><option value="description">Set description</option><option value="location">Set location</option><option value="move">Move to OU</option>
      <option value="add_group">Add to group</option><option value="remove_group">Remove from group</option><option value="enable">Enable</option><option value="disable">Disable</option></select></label>
    <label>Value (text, or the OU / group distinguished name) <input name="ad_value" placeholder="OU=Laptops,DC=corp,DC=example,DC=com"></label>`, (f) => ({ op: f.ad_op, value: f.ad_value.trim() })],
};
async function bulkToolDialog({ hosts = [], group = null } = {}) {
  const ra = await getRunAs();
  const who = group ? `every computer in the group ${group}` : hosts.length === 1 ? hosts[0] : `${hosts.length} computers`;
  const f = await formModal(`<h3>Configure ${esc(who)}</h3><label>What <select name="tool">${Object.entries(BULK_TOOLS).map(([k, t]) => `<option value="${k}">${esc(t[0])}</option>`).join("")}</select></label>
    ${Object.entries(BULK_TOOLS).map(([k, t]) => `<fieldset class="bulkf" data-bt="${k}">${t[1]}</fieldset>`).join("")}
    ${signInField(ra, { label: "Run as (sign in with)", note: "Changes run with the rights of this account (Windows updates run as System; Active Directory changes use the saved AD credential)." })}
    <p class="muted small">Goes through the deployment queue: a few PCs at a time, offline PCs get it when they come back, and each PC's result is in Software &gt; Deployments and its History.</p>`, true,
    (form) => { const show = () => form.querySelectorAll(".bulkf").forEach((fs) => { fs.hidden = fs.dataset.bt !== form.tool.value; }); form.tool.onchange = show; show(); });
  if (!f) return;
  const t = BULK_TOOLS[f.tool], args = t[2](f);
  if (!(await confirmBox(`${t[0]} on ${who}?`))) return;
  const req = f.tool === "windows_updates" ? { action: "windows_updates", value: args } : { action: "tool", tool: { tool: f.tool, args } };
  try { const r = await post("/api/fix/bulk", { ...req, hostnames: hosts, group, credential_id: credVal(f.credential_id) }); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
}
$("#bulkconfig").onclick = () => grid.selected.size ? bulkToolDialog({ hosts: [...grid.selected] }) : toast("Select one or more computers first.", true);

// ------------------------------------------------------------ deployment queue and log
const DEP_PILL = { queued: "warn", sending: "warn", running: "warn", success: "good", failed: "bad", expired: "bad", cancelled: "mute" };
const depStatus = (v, r) => `<span class="pill ${DEP_PILL[v] || "mute"}">${r.waiting_offline ? "waiting (PC offline)" : v === "sending" ? "sending" : esc(v)}</span>`;
function depTable(el, rows, withHost = true) {
  const cols = [...(withHost ? ["hostname"] : []), "label", "run_as", "status", "message", "who", "created", "finished", "attempts", "act"];
  table(el, rows.map((r) => ({ ...r, act: r.id })), cols, {
    labels: { label: "what", run_as: "run as", message: "result", who: "by", created: "queued", attempts: "tries", act: "" },
    cell: { hostname: hostLink, status: depStatus, run_as: (v) => `<span class="small">${esc(v || "scanning credentials")}</span>`, label: (v, r) => r.action === "script" ? `<a class="link" data-dview="${r.id}" title="Show the script and its full output">${esc(v)}</a>` : esc(v),
      message: (v, r) => `<span class="longtext small">${esc(r.action === "script" && v ? v.split("\n").slice(0, 3).join(" · ").slice(0, 300) : v || "")}</span>${r.status === "queued" && r.expires ? `<div class="muted small">gives up ${esc(r.expires)}</div>` : ""}`,
      act: (id, r) => r.status === "queued" ? `<a class="link" data-dcancel="${id}">Cancel</a>` : ["failed", "expired", "cancelled"].includes(r.status) ? `<a class="link" data-dretry="${id}">Retry</a>` : "" } });
  el.querySelectorAll("[data-host]").forEach((a) => a.onclick = () => openDevice(a.dataset.host));
  el.querySelectorAll("[data-dview]").forEach((a) => a.onclick = () => viewDeployment(a.dataset.dview));
  el.querySelectorAll("[data-dcancel]").forEach((a) => a.onclick = async () => { try { toast((await post(`/api/deployments/${a.dataset.dcancel}/cancel`, {})).output); } catch (e) { toast(errText(e), true); } refreshDeploy(); });
  el.querySelectorAll("[data-dretry]").forEach((a) => a.onclick = async () => { try { toast((await post(`/api/deployments/${a.dataset.dretry}/retry`, {})).output); } catch (e) { toast(errText(e), true); } refreshDeploy(); });
}
const refreshDeploy = () => (document.querySelector(".tab.active")?.id === "asset" ? openDevice(current) : loadDeploy());
let depTimer;
async function loadDeploy() {
  clearTimeout(depTimer);
  const d = await api(`/api/deployments?status=${encodeURIComponent($("#depshow").value)}`);
  const c = d.counts, waiting = (c.queued || 0) + (c.sending || 0) + (c.running || 0);
  $("#depbadge").textContent = waiting ? ` ${waiting}` : "";
  $("#depcounts").innerHTML = [["queued", "waiting"], ["running", "running"], ["success", "succeeded"], ["failed", "failed"], ["expired", "expired"]]
    .map(([k, l]) => `<span class="pill ${DEP_PILL[k]}">${c[k] || 0} ${l}</span>`).join(" ");
  depTable($("#deptable"), d.rows);
  $("#depf").oninput = () => { const f = $("#depf").value.toLowerCase(); depTable($("#deptable"), d.rows.filter((r) => [r.hostname, r.label, r.who, r.message].some((x) => String(x || "").toLowerCase().includes(f)))); };
  $("#depset").queue_days.value = d.queue_days; $("#depset").parallel.value = d.parallel;
  if (!$("#deploypane").hidden && $("#apps").classList.contains("active")) depTimer = setTimeout(loadDeploy, waiting ? 10000 : 60000);
}
$("#depshow").onchange = loadDeploy;
$("#depset").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/deployments/settings", { method: "PUT", body: JSON.stringify({ queue_days: +e.target.queue_days.value, parallel: +e.target.parallel.value }) }); toast("Saved."); }
  catch (er) { toast(errText(er), true); }
};
function appTab(t) {
  $("#apptabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.ptab === t));
  $("#deploypane").hidden = t !== "deploy"; $("#scriptspane").hidden = t !== "scripts"; $("#programspane").hidden = t !== "programs";
  if (t === "deploy") loadDeploy();
  if (t === "scripts") loadScripts();
}
$("#apptabs").querySelectorAll("button").forEach((b) => b.onclick = () => appTab(b.dataset.ptab));

let appRows = [];
loaders.apps = async () => {
  if (!$("#deploypane").hidden) return loadDeploy();
  if (!$("#scriptspane").hidden) return loadScripts();
  api("/api/deployments?status=queued,sending,running").then((d) => { $("#depbadge").textContent = d.rows.length ? ` ${d.rows.length}` : ""; }).catch(() => {});
  const r = await api("/api/apps");
  appRows = r.apps;
  const c = r.catalog || {};
  $("#appcat").innerHTML = c.updated ? `App catalog: ${esc(c.packages)} packages, downloaded ${fmtDate(c.updated)}` + (c.error ? ` · <span class="pill bad">${esc(c.error)}</span>` : "")
    : c.error ? `<span class="pill bad">App catalog download failed: ${esc(c.error)}</span>` : "App catalog not downloaded yet (Settings > App catalog).";
  renderApps();
};
function renderApps() {
  const show = $("#appshow").value;
  const rows = appRows.filter((a) => show === "all" || a.status === show).map((a) => ({ ...a, computers: a.installed, actions: "" }));
  table($("#apptable"), rows, ["name", "publisher", "computers", "outdated", "oldest", "newest", "latest_version", "catalog_id", "status", "actions"], {
    filterEl: $("#appf"), labels: { outdated: "behind", latest_version: "latest", catalog_id: "winget package" },
    cell: { status: swPill, outdated: (v) => (v ? `<span class="pill warn">${v}</span>` : "0"),
      name: (v, r) => `<a class="link" data-appname="${esc(v)}">${esc(v)}</a>`,
      actions: (_, r) => {
        const n = r.outdated - r.outdated_user;
        const upd = r.status === "outdated" && r.catalog_id && r.match_method !== "family" && n > 0
          ? `<button class="small" data-appupd="${esc(r.name)}">Update ${n}</button> ` : "";
        return `${upd}<a class="link small" data-apprule="${esc(r.name)}">rule</a>`;
      } } });
  const find = (n) => appRows.find((a) => a.name === n);
  $("#apptable").querySelectorAll("[data-appname]").forEach((a) => a.onclick = () => appComputers(a.dataset.appname));
  $("#apptable").querySelectorAll("[data-apprule]").forEach((a) => a.onclick = () => ruleModal(a.dataset.apprule));
  $("#apptable").querySelectorAll("[data-appupd]").forEach((b) => b.onclick = async () => {
    const a = find(b.dataset.appupd);
    const list = (await api(`/api/apps/computers?name=${encodeURIComponent(a.name)}&status=outdated`)).filter((x) => x.scope !== "user" && x.catalog_id === a.catalog_id);
    await appUpdate([...new Set(list.map((x) => x.hostname))], a.catalog_id, a.name);
  });
}
$("#appshow").onchange = renderApps;
async function appComputers(name) {
  const rows = await api(`/api/apps/computers?name=${encodeURIComponent(name)}`);
  const m = Object.assign(document.createElement("div"), { className: "modal" });
  m.innerHTML = `<div class="box wide"><h3>${esc(name)}</h3><div id="appc"></div><div class="row"><button class="ghost">Close</button></div></div>`;
  document.body.appendChild(m);
  table(m.querySelector("#appc"), rows, ["hostname", "version", "latest_version", "status", "scope"], { cell: { hostname: hostLink, status: swPill }, sort: "hostname" });
  m.querySelector("#appc").addEventListener("click", (e) => { if (e.target.dataset.host) m.remove(); });
  m.querySelector(".ghost").onclick = () => m.remove();
}
async function ruleModal(name = "") {
  const esc_re = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const f = await formModal(`<h3>App catalog rule</h3>
    <label>Programs whose name matches <input name="match" value="${esc(name ? `^${esc_re(name)}$` : "")}" placeholder="^Adobe Acrobat Reader"></label>
    <p class="muted small">A regular expression, not case sensitive. ^ and $ mean the whole name.</p>
    <label>Rule <select name="action"><option value="package">Use this winget package</option><option value="target">Treat this version as up to date</option><option value="ignore">Ignore (don't report as behind)</option></select></label>
    <label>Package id or version <input name="value" list="catpkgs" placeholder="Adobe.Acrobat.Reader.64-bit, or 8.0.4510"></label><datalist id="catpkgs"></datalist>
    <label>Note <input name="note" placeholder="optional, e.g. why"></label>`);
  if (!f) return;
  try { await post("/api/catalog/rules", f); toast("Rule saved. Statuses update in a few seconds."); setTimeout(() => { loaders.apps(); loadCatalog(); }, 3000); }
  catch (e) { toast(errText(e), true); }
}
document.addEventListener("input", async (e) => {   // package suggestions while typing in the rule form
  if (e.target.name !== "value" || !e.target.getAttribute("list") || e.target.value.length < 3) return;
  const sel = e.target.form.querySelector("[name=action]");
  if (sel.value !== "package") return;
  const r = await api(`/api/catalog/search?q=${encodeURIComponent(e.target.value)}`);
  $("#catpkgs").innerHTML = r.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} ${esc(p.latest_version)}</option>`).join("");
});
const RULE_LABEL = { ignore: "ignore", package: "use package", target: "up to date from version" };
async function loadCatalog() {
  const c = await api("/api/catalog");
  $("#catinfo").innerHTML = c.updated ? `${esc(c.packages)} packages, downloaded ${fmtDate(c.updated)}; last matched ${fmtDate(c.reconciled)}.` : "Not downloaded yet.";
  if (c.error) $("#catinfo").innerHTML += ` <span class="pill bad">${esc(c.error)}</span>`;
  table($("#catrules"), c.rules.map((r) => ({ ...r, rule: `${RULE_LABEL[r.action]} ${r.value || ""}`, del: r.id })), ["match", "rule", "note", "created_by", "del"], {
    labels: { del: "" }, cell: { del: (id) => `<a class="link small" data-rdel="${id}">delete</a>` } });
  $("#catrules").querySelectorAll("[data-rdel]").forEach((a) => a.onclick = async () => {
    if (await confirmBox("Delete this rule?")) { await api(`/api/catalog/rules/${a.dataset.rdel}`, { method: "DELETE" }); setTimeout(loadCatalog, 1500); }
  });
  $("#rebootform")["fix:reboot_hour"].value = appSettings?.["fix:reboot_hour"] ?? 2;
}
$("#catrefresh").onclick = async () => { const r = await post("/api/catalog/refresh", {}); toast(r.output); setTimeout(loadCatalog, 15000); };
$("#catrule").onclick = () => ruleModal();
$("#dhcpform").onsubmit = async (e) => {
  e.preventDefault();
  try { appSettings = await api("/api/settings", { method: "PUT", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) }); toast("Saved. Used from the next DC logons run."); }
  catch (er) { toast(errText(er), true); }
};
$("#rebootform").onsubmit = async (e) => {
  e.preventDefault();
  try { appSettings = await api("/api/settings", { method: "PUT", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) }); toast("Saved."); }
  catch (er) { toast(errText(er), true); }
};

// ------------------------------------------------------------ small UI helpers: toast, prompt, confirm, scan banner
function toast(msg, bad = false) {
  const t = Object.assign(document.createElement("div"), { className: `toast ${bad ? "bad" : ""}`, textContent: msg });
  document.body.appendChild(t); setTimeout(() => t.remove(), 6000);
}
function modal(html) {
  return new Promise((resolve) => {
    const m = Object.assign(document.createElement("div"), { className: "modal" });
    m.innerHTML = `<form class="box">${html}<div class="row"><button type="submit">OK</button><button type="button" class="ghost">Cancel</button></div></form>`;
    document.body.appendChild(m);
    const done = (v) => { m.remove(); resolve(v); };
    m.querySelector(".ghost").onclick = () => done(null);
    m.querySelector("form").onsubmit = (e) => { e.preventDefault(); done(m.querySelector("input")?.value ?? true); };
    (m.querySelector("input") || m.querySelector("button")).focus();
  });
}
const ask = (label) => modal(`<label>${esc(label)}<input></label>`);
const confirmBox = (text) => modal(`<p>${esc(text)}</p>`);

const JOB_LABEL = { ad: "Active Directory", snmp: "switches", pcs: "PCs", pcs_updates: "PCs and Windows Update", dc_logons: "domain controller logs" };
let statusTimer;
// Header indicator for every scan (links to the Scanning view); the big banner only for scans started by hand.
async function pollStatus() {
  clearTimeout(statusTimer);
  try {
    const s = await api("/api/status");
    const b = $("#scanbanner"), ind = $("#scanind");
    const manual = s.running.filter((r) => !r.job.startsWith("job: "));
    const busy = s.running.length || s.queued;
    ind.hidden = !busy;
    if (busy) $("#scanindtext").textContent = `Scanning${s.running.length ? ` ${s.running.length}` : ""}${s.queued ? ` · ${s.queued} queued` : ""}`;
    ind.title = s.running.map((r) => r.job.replace(/^job: /, "")).join(", ") || "Jobs waiting for a free slot";
    if (manual.length) {
      const names = manual.map((r) => r.job.startsWith("rescan:") ? r.job.slice(7) : JOB_LABEL[r.job] || r.job);
      b.innerHTML = `<span class="spinner"></span><div><b>Scanning ${esc(names.join(", "))}…</b>
        <div class="muted">This can take a few minutes depending on the size of your network. Results appear as they come in.</div></div>
        <button class="ghost" id="scanview">Show progress</button><button class="ghost" id="refreshnow">Refresh</button>`;
      b.hidden = false;
      $("#refreshnow").onclick = refreshActive;
      $("#scanview").onclick = () => showTab("scanning");
      b.dataset.was = "1";
    } else {
      if (b.dataset.was) { b.dataset.was = ""; refreshActive(); }
      b.hidden = true;
    }
    statusTimer = setTimeout(pollStatus, busy ? 4000 : 15000);
  } catch { statusTimer = setTimeout(pollStatus, 30000); }
}
$("#scanind").onclick = () => showTab("scanning");
// keep status dots and uptime live without a manual refresh
setInterval(() => {
  if (document.hidden || document.querySelector(".modal")) return;
  const t = document.querySelector(".tab.active")?.id;
  if (t === "computers") loaders.computers();
}, 60000);

// ------------------------------------------------------------ Scanning view: running (with progress), queue, upcoming, recent
const dur = (sec) => sec == null ? "" : sec < 60 ? `${sec}s` : sec < 3600 ? `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}s` : `${Math.floor(sec / 3600)}h ${String(Math.floor(sec % 3600 / 60)).padStart(2, "0")}m`;
const STEP_LABEL = { ping: "Ping", ad: "AD import", snmp: "IP ranges (SNMP + sweep)", pcs: "PC inventory", pcs_updates: "PC inventory + updates", dc_logons: "DC logons" };
let scanTimer;
loaders.scanning = async () => {
  clearTimeout(scanTimer);
  if (!$("#scanning").classList.contains("active")) return;
  let d;
  try { d = await api("/api/scanning"); } catch (e) { scanTimer = setTimeout(loaders.scanning, 10000); return; }
  $("#scancap").textContent = `At most ${d.max_concurrent} job${d.max_concurrent > 1 ? "s" : ""} at once (Settings, Scan schedule).`;
  $("#scanrunning").innerHTML = d.running.length ? d.running.map((r) => {
    const pct = r.total ? Math.round(100 * r.done / r.total) : null;
    const steps = r.steps.length > 1 ? `<div class="steps">${r.steps.map((st, i) => `<span class="${i + 1 < r.step_i ? "done" : i + 1 === r.step_i ? "now" : ""}">${esc(STEP_LABEL[st] || st)}</span>`).join("")}</div>` : "";
    const hosts = r.total ? `<b>${r.done}</b> of ${r.total} ${r.step === "dc_logons" ? "DCs" : "PCs"} done${r.failed ? `, <span class="bad">${r.failed} failed</span>` : ""} (${pct}%)` :
      `<span class="muted">${esc(STEP_LABEL[r.step] || r.step || "starting")}…</span>`;
    const cur = r.current.length ? `<div class="muted small">Now scanning: ${esc(r.current.join(", "))}${r.in_flight > r.current.length ? ` and ${r.in_flight - r.current.length} more` : ""}</div>` : "";
    // why hosts failed, grouped (PCs with the same problem count together), and the latest failures by name
    const why = (r.reasons || []).length ? `<div class="small"><b>Why they failed:</b><ul class="whylist">${r.reasons.map((x) =>
      `<li><b>${x.count}</b> × <span class="code">${esc(x.reason)}</span></li>`).join("")}</ul>
      <details data-fails="${esc(r.key)}" ${openFails.has(r.key) ? "open" : ""}><summary>Latest failures by computer</summary>
      <div class="faillist">${(r.failures || []).map((f) => `<div><b>${esc(f.host)}</b> <span class="muted">${esc(f.reason)}</span></div>`).join("")}</div></details></div>` : "";
    return `<div class="runcard"><div class="top"><b>${esc(r.name)}</b>
        <span class="muted">${r.who ? `started by ${esc(r.who)}` : r.job_id ? "scheduled" : "scan now"} · running ${dur(r.elapsed)}${r.eta != null ? ` · about ${dur(r.eta)} left` : ""}</span>
        ${r.cancelling ? `<span class="pill warn">stopping…</span>` : ""}
        <span class="actions">${r.job_id && !r.cancelling ? `<button class="ghost" data-scancel="${r.job_id}">Cancel</button>` : ""}${!r.job_id && /^once:\d+$/.test(r.key) && !r.cancelling ? `<button class="ghost" data-oncecancel="${r.key.slice(5)}">Cancel</button>` : ""}</span></div>
      ${steps}<div class="pbar ${pct == null ? "indet" : ""}"><i style="width:${pct ?? 0}%"></i></div>${hosts}${cur}${why}</div>`;
  }).join("") : `<p class="muted">Nothing is scanning right now.</p>`;
  $("#scanrunning").querySelectorAll("details[data-fails]").forEach((el) => el.ontoggle = () => el.open ? openFails.add(el.dataset.fails) : openFails.delete(el.dataset.fails));
  table($("#scanqueue"), d.queued.map((q) => ({ ...q, act: q.job_id })), ["position", "name", "waiting", "starts_in", "expected", "act"], {
    labels: { position: "#", waiting: "waiting for", starts_in: "should start", expected: "takes about", act: "" },
    cell: { waiting: (v) => dur(v), starts_in: (v) => v ? `in about ${dur(v)}` : "next free slot", expected: (v) => v ? dur(v) : "",
      act: (id, r) => `${r.position > 1 ? `<a class="link" data-sfront="${id}">Move to front</a> · ` : ""}<a class="link" data-scancel="${id}">Remove</a>` } });
  if (!d.queued.length) $("#scanqueue").innerHTML = `<p class="muted">The queue is empty.</p>`;
  table($("#scanupcoming"), d.upcoming, ["next_run", "name", "schedule", "expected"], { labels: { next_run: "starts", expected: "takes about" },
    cell: { next_run: fmtDate, expected: (v) => v ? dur(v) : "" } });
  if (!d.upcoming.length) $("#scanupcoming").innerHTML = `<p class="muted">No scheduled jobs. Add them in Settings, Scan schedule.</p>`;
  table($("#scanrecent"), d.recent, ["finished", "name", "seconds", "ok", "result"], { labels: { seconds: "took", ok: "" },
    cell: { finished: fmtDate, seconds: (v) => dur(v), name: (v) => esc(JOB_LABEL[v] ? `Scan now: ${JOB_LABEL[v]}` : String(v).replace(/^job: /, "")),
      ok: (v, r) => { const sk = !v && /^Skipped/.test(r.result || ""); return `<span class="pill ${r.cancelled || sk ? "warn" : v ? "good" : "bad"}">${r.cancelled ? "cancelled" : sk ? "skipped" : v ? "ok" : "failed"}</span>`; },
      result: (v) => `<span class="longtext small">${esc(v || "")}</span>` } });
  $("#scanning").querySelectorAll("[data-scancel]").forEach((a) => a.onclick = async () => {
    if (!(await confirmBox("Cancel this scan? PCs already being scanned finish; the rest are skipped until the next run."))) return;
    try { const r = await post(`/api/scanning/${a.dataset.scancel}/cancel`, {}); toast(r.output); } catch (e) { toast(errText(e), true); }
    loaders.scanning(); pollStatus();
  });
  $("#scanning").querySelectorAll("[data-oncecancel]").forEach((a) => a.onclick = async () => {
    if (!(await confirmBox("Cancel this one-time scan? PCs already being scanned finish; the rest are skipped."))) return;
    try { const r = await post(`/api/scanning/once/${a.dataset.oncecancel}/cancel`, {}); toast(r.output); } catch (e) { toast(errText(e), true); }
    loaders.scanning(); pollStatus();
  });
  $("#scanning").querySelectorAll("[data-sfront]").forEach((a) => a.onclick = async () => {
    try { const r = await post(`/api/scanning/${a.dataset.sfront}/front`, {}); toast(r.output); } catch (e) { toast(errText(e), true); }
    loaders.scanning();
  });
  scanTimer = setTimeout(loaders.scanning, d.running.length || d.queued.length ? 3000 : 15000);
};

// ------------------------------------------------------------ one-time scan: type what to scan, pick scans and the account, run once
// Nothing is saved: no scan target, no scan job. Results go into the inventory like any scan; the run is in Recently
// finished and the audit log.
let onceLast = null;          // what was typed last time, so a second scan starts from it
async function oneTimeScan(prefill = "") {
  let o, ra;
  try { [o, ra] = await Promise.all([api("/api/scan/once"), getRunAs()]); } catch (e) { toast(errText(e), true); return; }
  const v = onceLast || { targets: "", kind: "auto", scans: o.default_scans, credential_id: "", snmp_ids: [], max_parallel: "" };
  const f = await formModal(`<h3>One-time scan</h3>
    <p class="muted small">Scans once, now, without saving a scan target or a scan job. Results go into the inventory like any other scan.</p>
    <label>What to scan <textarea name="targets" rows="3" required placeholder="10.0.0.25, 10.0.1.0/24, 10.0.2.10-60, PC-0123, jsmith, CORP\jsmith, corp.example.com/Sites/Office/PCs">${esc(prefill || v.targets)}</textarea></label>
    <p class="muted small">IP addresses, ranges (10.0.2.10-60) or CIDRs, computer names, usernames, AD OUs (as ADUC shows them, or a DN) or a whole domain. Several at once: separate them with commas or new lines.</p>
    <label>It is <select name="kind">${Object.entries(o.kinds).map(([k, l]) => `<option value="${k}" ${k === v.kind ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label>
    <div data-oncepreview class="small"></div>
    <fieldset><legend>Scans</legend>
      ${Object.entries(o.scans).map(([k, l]) => `<label class="check"><input type="checkbox" data-multi="1" name="scans" value="${k}" ${v.scans.includes(k) ? "checked" : ""}> ${esc(l)}</label>`).join("")}
      <p class="muted small">A username gets its AD details and, with PC inventory, the 5 computers it signed in to most recently. An OU or a domain with PC inventory scans every PC in it.</p></fieldset>
    ${signInField(ra, { label: "Sign in with (AD, WinRM and DC logons)", selected: v.credential_id ?? "",
      note: "Scanning credentials = the accounts ticked on your saved scan targets, tried in order. Pick one account to scan with only that one." })}
    ${o.snmp.length ? `<fieldset><legend>SNMP credentials to try <span class="muted small">(none ticked = the ones on your saved targets)</span></legend>
      ${o.snmp.map((c) => `<label class="check"><input type="checkbox" data-multi="1" name="snmp_ids" value="${c.id}" ${v.snmp_ids.includes(String(c.id)) ? "checked" : ""}> ${esc(c.name)} <span class="muted small">${c.kind === "snmp3" ? "SNMPv3" : "SNMP v2c"}</span></label>`).join("")}</fieldset>` : ""}
    <label>PCs scanned at once <input name="max_parallel" type="number" min="1" max="64" placeholder="16" value="${esc(v.max_parallel || "")}" style="width:5em"></label>`, true, (form) => {
    const out = form.querySelector("[data-oncepreview]");
    let t;
    const show = async () => {
      const targets = form.targets.value.trim();
      if (!targets) { out.innerHTML = ""; return; }
      const scans = [...form.querySelectorAll("input[name=scans]:checked")].map((i) => i.value);
      try {
        const p = await post("/api/scan/once/preview", { targets, kind: form.kind.value, scans });
        out.innerHTML = `<ul class="whylist">${p.targets.map((e) => `<li><b>${esc(e.input)}</b>: ${e.error ? `<span class="bad">${esc(e.error)}</span>`
          : `${esc(e.label)}${e.domain && ["host", "ad_user"].includes(e.kind) ? ` <span class="muted">in ${esc(e.domain)}</span>` : ""}`}</li>`).join("")}</ul>
          ${p.steps.length ? `<span class="muted">Runs: ${p.steps.map((s) => esc(STEP_LABEL[s] || s)).join(", ")}</span>` : `<span class="bad">None of the ticked scans applies to this.</span>`}`;
      } catch (e) { out.innerHTML = `<span class="bad">${esc(errText(e))}</span>`; }
    };
    const later = () => { clearTimeout(t); t = setTimeout(show, 350); };
    form.targets.addEventListener("input", later);
    form.kind.addEventListener("change", show);
    form.querySelectorAll("input[name=scans]").forEach((i) => i.addEventListener("change", show));
    show();
  });
  if (!f) return;
  onceLast = { ...f, credential_id: f.credential_id };
  try {
    const r = await post("/api/scan/once", { targets: f.targets, kind: f.kind, scans: f.scans, credential_id: credVal(f.credential_id),
      snmp_ids: (f.snmp_ids || []).length ? f.snmp_ids.map(Number) : null, max_parallel: f.max_parallel ? Number(f.max_parallel) : null });
    toast(r.output);
    showTab("scanning");
    setTimeout(pollStatus, 500);
  } catch (e) { toast(errText(e), true); }
}
$("#scanonce").onclick = () => oneTimeScan();
document.querySelectorAll("[data-scanonce]").forEach((b) => b.onclick = () => oneTimeScan());

// #asset/<pc> and #user/<name> deep links
function route(fallback) {
  const m = location.hash.match(/^#(asset|user)\/(.+)$/);
  if (m) return m[1] === "asset" ? openDevice(decodeURIComponent(m[2])) : openUser(decodeURIComponent(m[2]));
  showTab(fallback || document.querySelector("#tabs .active")?.dataset.tab || "computers");
}
const refreshActive = () => { const t = document.querySelector(".tab.active")?.id; t === "asset" ? openDevice(current) : t === "userpage" ? openUser(curUser) : loaders[t]?.(); };
window.addEventListener("popstate", () => route());

// ------------------------------------------------------------ DameWare Mini Remote Control (dameware:// handler on the tech PC)
let appSettings = null;
const getSettings = async () => (appSettings = appSettings || await api("/api/settings"));
async function dameware(host) {
  if (!host) return toast("No computer known for this user yet.", true);
  const s = await getSettings();
  toast(`Opening DameWare to ${host}… If nothing happens, install the NetInventory DameWare launcher on this PC.`);
  location.href = `dameware://connect/?host=${encodeURIComponent(host)}&mode=${s.dameware_mode === "saved" ? "saved" : "windows"}`;
}

// ------------------------------------------------------------ users list (AD users) + user page
const yesNo = (v, bad) => (v === null || v === undefined ? "" : `<span class="pill ${v ? (bad ? "bad" : "good") : "mute"}">${v ? "Yes" : "No"}</span>`);
const shortOu = (v) => `<span title="${esc(v)}">${esc((v || "").split(",")[0].replace("OU=", ""))}</span>`;
let userRows = [];
let userOnly = null;     // { title, names: Set } when the list shows one user group (Groups > Show in Users)
loaders.users = async () => {
  const r = await post("/api/query", { dataset: "v_users", sort: "username", limit: 50000 });
  userRows = r.rows; renderUsers();
};
function showUsers(names, title) {
  userOnly = { title, names: new Set(names) }; $("#ustate").value = "";
  showTab("users");
}
function renderUsers() {
  const st = $("#ustate").value, pe = $("#upresets");
  pe.hidden = !userOnly;
  pe.innerHTML = userOnly ? `<span class="muted">Showing</span><span class="chip">${esc(userOnly.title)} <a title="Show all users" id="uclearpreset">×</a></span>` : "";
  if (userOnly) $("#uclearpreset").onclick = () => { userOnly = null; renderUsers(); };
  const rows = userRows.filter((u) => (!userOnly || userOnly.names.has(u.username))
    && (!st || (st === "enabled" ? u.enabled : st === "disabled" ? !u.enabled : u.locked)));
  table($("#utable"), rows, ["username", "display_name", "department", "title", "email", "ou", "groups", "enabled", "locked", "last_logon", "last_computer", "computer_count"], {
    filterEl: $("#ufilter"), labels: { computer_count: "PCs", last_computer: "last PC" },
    cell: { username: userLink, last_computer: hostLink, ou: shortOu, enabled: (v) => yesNo(v), locked: (v) => (v ? `<span class="pill bad">Locked</span>` : ""),
      last_logon: (v) => `${esc(fmtDate(v))} <span class="muted">${ago(v)}</span>` } });
}
$("#ustate").onchange = renderUsers;

let curUser = null, userData = null;
function showSection(id, tab) {
  $("#drawer").hidden = true;
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === id));
}
async function openUser(user) {
  user = String(user).replace(/^.*\\/, "").toLowerCase();
  if (location.hash !== `#user/${encodeURIComponent(user)}`) history.pushState(null, "", `#user/${encodeURIComponent(user)}`);
  curUser = user;
  showSection("userpage", "users");
  const d = userData = await api(`/api/users/${encodeURIComponent(user)}`);
  const u = d.user;
  const state = !d.in_ad ? `<span class="pill mute">not in AD data</span>` : `${u.enabled ? `<span class="pill good">Enabled</span>` : `<span class="pill mute">Disabled</span>`}
    ${u.locked ? `<span class="pill bad">Locked out</span>` : ""}${u.password_never_expires ? ` <span class="pill warn">Password never expires</span>` : ""}`;
  $("#usertitle").innerHTML = `<div class="atitle"><span class="dot ${u.locked ? "bad" : u.enabled ? "good" : "warn"}"></span>${esc(u.display_name || u.username)}
    <span class="muted">${esc(u.domain ? u.domain + "\\" : "")}${esc(u.username)}</span></div>
    <div class="muted">${esc(u.title || "")}${u.department ? " · " + esc(u.department) : ""} ${state}</div>`;
  document.querySelectorAll("[data-uact]").forEach((b) => {
    const a = b.dataset.uact;
    b.hidden = (a === "unlock" && !u.locked) || (a === "enable" && (u.enabled || !d.in_ad)) || (a === "disable" && (!u.enabled || !d.in_ad))
      || (["reset_password", "must_change"].includes(a) && !d.in_ad) || (a === "copy_email" && !u.email) || (a === "copy_dn" && !d.dn);
  });
  renderUserTab($("#usertabs .active")?.dataset.utab || "general");
}
function renderUserTab(tab) {
  const d = userData, u = d.user, el = $("#userbody");
  $("#usertabs").querySelectorAll("button").forEach((b) => {
    b.classList.toggle("active", b.dataset.utab === tab);
    const n = { computers: d.computers.length, groups: d.groups.length, logons: d.logons.length, audit: d.audit.length }[b.dataset.utab];
    if (b.querySelector("i")) b.querySelector("i").textContent = n ? ` ${n}` : "";
  });
  if (tab === "general") {
    const pwdAge = u.password_last_set ? Math.floor((Date.now() - new Date(u.password_last_set.replace(" ", "T") + "Z")) / 864e5) : null;
    el.innerHTML = `<div class="ugrid">
      <div class="panel"><h3>General</h3>
        ${kvRow("Display name", esc(u.display_name))}${kvRow("First name", esc(u.first_name))}${kvRow("Last name", esc(u.last_name))}
        ${kvRow("Username", esc(u.username))}${kvRow("UPN", esc(u.upn))}${kvRow("E-mail", u.email ? `<a class="link" href="mailto:${esc(u.email)}">${esc(u.email)}</a>` : "")}
        ${kvRow("Telephone", esc(u.phone))}${kvRow("Mobile", esc(u.mobile))}${kvRow("Description", esc(u.description))}
        <h3>Organization</h3>
        ${kvRow("Title", esc(u.title))}${kvRow("Department", esc(u.department))}${kvRow("Company", esc(u.company))}
        ${kvRow("Office", esc(u.office))}${kvRow("Manager", esc(u.manager))}
      </div>
      <div class="panel"><h3>Account</h3>
        ${kvRow("Enabled", yesNo(u.enabled))}${kvRow("Locked out", yesNo(u.locked, true))}${kvRow("Bad passwords", u.bad_pwd_count ?? "")}
        ${kvRow("Password set", u.password_last_set ? `${fmtDate(u.password_last_set)} <span class="muted">${pwdAge} days ago</span>` : "")}
        ${kvRow("Never expires", yesNo(u.password_never_expires, true))}
        ${kvRow("Last logon", u.last_logon ? `${fmtDate(u.last_logon)} <span class="muted">${ago(u.last_logon)}</span>` : "")}
        ${kvRow("Created", fmtDate(u.created))}${kvRow("Changed", fmtDate(u.changed))}
        <h3>Directory</h3>
        ${kvRow("OU", esc(u.ou))}${kvRow("Logon script", esc(u.logon_script))}${kvRow("Home folder", esc(u.home_directory))}${kvRow("SID", `<span class="small">${esc(u.sid)}</span>`)}
      </div>
      <div class="panel"><h3>Last computer</h3>
        ${d.computers[0] ? `${kvRow("Computer", hostLink(d.computers[0].hostname))}${kvRow("Logged on", `${fmtDate(d.computers[0].last_logon)} <span class="muted">${ago(d.computers[0].last_logon)}</span>`)}
          ${kvRow("OS", esc((d.computers[0].os || "").replace("Microsoft ", "") + " " + (d.computers[0].os_display_version || "")))}${kvRow("IP", esc(d.computers[0].ip))}
          ${kvRow("Switch port", d.computers[0].switch_name ? `<b>${esc(d.computers[0].switch_name)}</b> ${esc(d.computers[0].switch_port)}` : "")}
          <div class="row" style="margin-top:8px"><button data-dw="${esc(d.computers[0].hostname)}">Remote control</button></div>` : `<p class="muted">No logons seen yet.</p>`}
        <h3>Groups</h3><div class="chips">${d.groups.slice(0, 12).map((g) => `<span class="chip">${esc(g.name)}</span>`).join("") || `<span class="muted">None</span>`}</div>
        <h3>NetInventory groups</h3><div class="chips">${(d.ni_groups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join("") || `<span class="muted">None</span>`}</div>
      </div></div>`;
  } else if (tab === "computers") {
    el.innerHTML = `<p class="muted">Computers this user logged on to, newest first (from DC and PC logon events).</p><div id="ucomp"></div>`;
    table($("#ucomp"), d.computers.map((c) => ({ ...c, remote: c.hostname })), ["hostname", "last_logon", "logon_count", "os", "os_display_version", "ip", "switch_name", "switch_port", "remote"], {
      labels: { os_display_version: "version", remote: "" },
      cell: { hostname: hostLink, os: (v) => esc((v || "").replace("Microsoft ", "")), remote: (v) => `<a class="link" data-dw="${esc(v)}">Remote</a>`,
        last_logon: (v) => `${esc(fmtDate(v))} <span class="muted">${ago(v)}</span>` } });
  } else if (tab === "groups") {
    el.innerHTML = `<div id="ugroups"></div>`;
    table($("#ugroups"), d.groups, ["name", "type"], { sort: "name" });
  } else if (tab === "logons") {
    el.innerHTML = `<p class="muted">Computer is the PC the user was on, found from the event's workstation name or IP address
      (matched to the Computers list, the switches' ARP tables, then DNS). Domain controller is the DC that checked the sign-in.</p><div id="ulogons"></div>`;
    table($("#ulogons"), d.logons, ["time", "hostname", "logon_type", "ip", "dc"], { labels: { hostname: "computer", dc: "domain controller" },
      cell: { hostname: logonHost, logon_type: logonType, dc: dcCell } });
  } else if (tab === "audit") {
    el.innerHTML = `<p class="muted">Actions taken on this account from NetInventory.</p><div id="uaudit"></div>`;
    table($("#uaudit"), d.audit, ["time", "actor", "action", "result"], { cell: { result: (v) => `<span class="longtext ${/^Failed/.test(v || "") ? "pill bad" : ""}">${esc(v)}</span>` } });
  } else if (tab === "jira") {
    jiraTab(el, "user", curUser);
  }
  el.querySelectorAll("[data-dw]").forEach((b) => b.onclick = () => dameware(b.dataset.dw));
}
$("#usertabs").querySelectorAll("button").forEach((b) => b.onclick = () => renderUserTab(b.dataset.utab));
document.querySelectorAll("[data-uact]").forEach((b) => b.onclick = async () => {
  const a = b.dataset.uact, d = userData, u = d.user, last = d.computers[0]?.hostname || u.last_computer;
  if (a === "back") return showTab("users");
  if (a === "remote") return dameware(last);
  if (a === "message") return messageDialog(last, { user: u.username });
  if (a === "rdp") { if (!last) return toast("No computer known for this user yet.", true); location.href = `/api/devices/${encodeURIComponent(last)}/rdp`; return; }
  if (a === "copy_email" || a === "copy_dn") {
    const v = a === "copy_email" ? u.email : d.dn;
    try { await navigator.clipboard.writeText(v); toast(`Copied ${v}`); } catch { toast(v); }
    return;
  }
  let body = {};
  if (a === "reset_password") {
    const f = await formModal(`<h3>Reset password for ${esc(u.display_name || u.username)}</h3>
      <label>New password<input name="password" type="password" autocomplete="new-password" required minlength="8"></label>
      <label>Confirm<input name="confirm" type="password" autocomplete="new-password" required></label>
      <label class="chk"><input type="checkbox" name="must_change" checked> User must change password at next logon</label>
      <p class="hint">Needs LDAPS (636) on the domain controller and a credential allowed to reset passwords.</p>`);
    if (!f) return;
    if (f.password !== f.confirm) return toast("The passwords don't match.", true);
    body = { password: f.password, must_change: !!f.must_change };
  } else {
    const q = { unlock: `Unlock ${u.username}?`, must_change: `Make ${u.username} change their password at next logon?`,
      enable: `Enable the account ${u.username}?`, disable: `Disable the account ${u.username}? They will be signed out of new sessions and can't log on.` }[a];
    if (!(await confirmBox(q))) return;
  }
  b.disabled = true;
  try { const r = await post(`/api/users/${encodeURIComponent(curUser)}/action/${a}`, body); toast(r.output, !r.ok); openUser(curUser); }
  catch (e) { toast(e.message, true); }
  b.disabled = false;
});
// a modal with a form; resolves to {name: value} (checkboxes true/false) or null
function formModal(html, wide = false, init = null) {
  return new Promise((resolve) => {
    const m = Object.assign(document.createElement("div"), { className: "modal" });
    m.innerHTML = `<form class="box ${wide ? "wide" : ""}">${html}<div class="row"><button type="submit">OK</button><button type="button" class="ghost">Cancel</button></div></form>`;
    document.body.appendChild(m);
    const form = m.querySelector("form");
    const done = (v) => { m.remove(); resolve(v); };
    m.querySelector(".ghost").onclick = () => done(null);
    form.onsubmit = (e) => {
      e.preventDefault();
      const out = {};
      form.querySelectorAll("input, select, textarea").forEach((i) => {
        if (!i.name) return;
        if (i.type === "radio") { if (i.checked) out[i.name] = i.value; return; }
        if (i.type === "checkbox") { if (i.dataset.multi) { (out[i.name] = out[i.name] || []); if (i.checked) out[i.name].push(i.value); } else out[i.name] = i.checked; }
        else out[i.name] = i.value;
      });
      done(out);
    };
    if (init) init(form);
    form.querySelector("input:not([type=checkbox]), select")?.focus();
  });
}

// ------------------------------------------------------------ port map / network
// Find a device on any switch (was the separate Port map page): searched on demand, so nothing big loads up front.
async function findOnPorts(q) {
  const box = $("#pmtable");
  if (!q.trim()) { box.innerHTML = ""; return; }
  box.innerHTML = `<p class="muted">Searching…</p>`;
  let r;
  try { r = await api(`/api/port-find?q=${encodeURIComponent(q.trim())}`); } catch (e) { box.innerHTML = `<p class="muted">${esc(errText(e))}</p>`; return; }
  if (!r.rows.length) { box.innerHTML = `<p class="muted">Not found on any access port. It may be on Wi-Fi, behind an unpolled switch, or not seen since the last scan.</p>`; return; }
  table(box, r.rows, ["switch_name", "port", "port_alias", "vlan", "hostname", "phone", "ip", "mac", "last_seen"], {
    labels: { switch_name: "switch", port_alias: "alias", phone: "behind phone" },
    cell: { hostname: (v, r) => (v ? `${hostLink(v)} ${viaPill(r.matched_by)}` : r.device_kind ? kindPill(r.device_kind)
        : r.dhcp_name ? `${esc(r.dhcp_name)} <span class="small muted">DHCP name</span>` : hostLink(v)),
      ip: (v, r) => esc(v || r.dhcp_ip), mac: macCell, port: (v, r) => portLink(r.switch_name, r.switch_ip, v),
      switch_name: (v, r) => `<a class="link" data-pick="${esc(r.switch_ip)}">${esc(v || r.switch_ip)}</a>` } });
}
loaders.dcs = async () => {
  const dc = await post("/api/query", { dataset: "v_domain_controllers" });
  table($("#dctable"), dc.rows, ["hostname", "os", "site", "is_gc", "fsmo_roles", "last_seen"]);
};
// Scan now on the Network tab: one device (button on its row) or all of them (Scan all). The scan runs on the server
// (devscan.py, also on the Scanning tab); here we poll its result, then reload the tab so the row shows the new data.
const ndScan = { busy: {}, last: {}, polling: new Set() };
async function ndScanStart(ips) {
  let r;
  try { r = await post("/api/network-devices/scan", { ips }); } catch (e) { toast(errText(e), true); return; }
  toast(r.output);
  r.ips.forEach((ip) => { ndScan.busy[ip] = r.key; delete ndScan.last[ip]; });
  ndScanRender();
  ndScanPoll(r.key);
}
async function ndScanPoll(key) {
  if (ndScan.polling.has(key)) return;
  ndScan.polling.add(key);
  const n = key.split(":")[1];
  try {
    for (;;) {
      await new Promise((res) => setTimeout(res, 2000));
      let st;
      try { st = await api(`/api/network-devices/scan/${n}`); } catch (e) { continue; }
      if (st.running) { ndScanRender(st, key); continue; }
      Object.entries(ndScan.busy).forEach(([ip, k]) => { if (k === key) delete ndScan.busy[ip]; });
      Object.entries(st.results || {}).forEach(([ip, x]) => { ndScan.last[ip] = x; });
      if (!st.unknown) toast(st.message || "Scan finished", !st.ok);
      if ($("#network").classList.contains("active")) await loaders.network(); else ndScanRender();
      break;
    }
  } finally { ndScan.polling.delete(key); }
}
// Redraw just the scan cells and the Scan all line (no reload of the table).
function ndScanRender(st, key) {
  document.querySelectorAll("[data-ndcell]").forEach((td) => { td.innerHTML = ndScanCell(td.dataset.ndcell); });
  const keys = new Set(Object.values(ndScan.busy));
  const note = $("#ndscannote");
  if (note) note.innerHTML = keys.size ? `<span class="pill warn">scanning ${Object.keys(ndScan.busy).length} device${Object.keys(ndScan.busy).length === 1 ? "" : "s"}…</span>${st && st.total > 1 ? ` <span class="small muted">${st.done} of ${st.total} done</span>` : ""} <span class="small muted">Also on the Scanning tab, where it can be cancelled.</span>` : "";
}
function ndScanCell(ip) {
  if (ndScan.busy[ip]) return `<span class="pill warn">scanning…</span>`;
  const last = ndScan.last[ip];
  const res = last ? ` <span class="pill ${last.ok ? "good" : "bad"}" title="${esc(last.message || "")}">${last.ok ? "done" : "failed"}</span>` : "";
  return `<button class="ghost small" data-ndscan="${esc(ip)}" title="Poll this device over SNMP now">Scan now</button>${res}`;
}
// ------------------------------------------------------------ printers (Network tab): status, toner, where they plug in
// Polled over SNMP (printers.py). Status is the worst of: error > service > warning > ready.
const PR_STATUS = { error: ["error", "bad"], service: ["service needed", "svc"], warning: ["warning", "warn"], ready: ["ready", "good"] };
const prView = { only: "", rows: [] };
const prStatus = (v, r) => {
  const [l, c] = PR_STATUS[v] || [v || "unknown", "mute"];
  const nr = r.poll_error ? ` <span class="pill mute" title="${esc(r.poll_error)}">no response</span>` : "";
  return `<span class="pill ${c}" title="${esc(r.status_detail || "")}">${esc(l)}</span>${nr}${r.state && v === "ready" && r.state !== "other" && r.state !== "unknown" ? ` <span class="small muted">${esc(r.state)}</span>` : ""}`;
};
const tonerRow = (s) => {
  const cls = s.flag === "out" || s.flag === "full" ? "out" : s.flag ? "low" : "";
  const n = s.pct != null ? `${s.pct}%` : s.some_left ? "OK" : "?";
  const tip = `${s.name}: ${s.pct != null ? `${s.pct}% left` : s.some_left ? "some left (the printer doesn't report a level)" : "level not reported"}${s.flag ? ` (${s.flag})` : ""}`;
  const label = s.color ? s.color[0].toUpperCase() + s.color.slice(1) : s.name;
  return `<div class="t ${cls}" title="${esc(tip)}"><span class="small">${esc(label.length > 9 ? label.slice(0, 9) + "…" : label)}</span><span class="bar"><i class="${esc(s.color)}" style="width:${s.pct != null ? s.pct : s.some_left ? 50 : 0}%;${s.pct == null ? "opacity:.35" : ""}"></i></span><span class="n">${n}</span></div>`;
};
const tonerCell = (v, r) => {
  const t = (r.supplies || []).filter((s) => s.toner);
  if (!t.length) return `<span class="muted small">not reported</span>`;
  return `<div class="toner">${t.map(tonerRow).join("")}</div>`;
};
const prConn = (v, r) => (r.switch_port ? `${portLink(r.switch_name, r.switch_ip, r.switch_port, `${r.switch_name || r.switch_ip} ${r.switch_port}`)}${r.vlan ? `<br><span class="small muted">VLAN ${esc(r.vlan)}</span>` : ""}`
  : `<span class="small muted" title="Its MAC wasn't found on an access port of a polled switch">not found on a switch</span>`);
const prNet = (v, r) => `<a class="link" href="http://${esc(r.ip)}/" target="_blank" rel="noopener" title="Open the printer's web page">${esc(r.ip)}</a>`
  + `${(r.other_ips || []).length ? ` <span class="small muted" title="The same printer (same serial, UUID or MAC) also answers at ${esc(r.other_ips.join(", "))}">+${r.other_ips.length}</span>` : ""}`
  + `${r.mac ? `<br><code class="small">${esc(r.mac)}</code>` : ""}`;
// Identification (printerid.py): which sources found the printer and how sure we are it's one
let PR_SRC = {};
const prSrcLabel = (s) => PR_SRC[s] || s;
const prConf = (pct) => (pct == null ? "" : `<span class="pill ${pct >= 80 ? "good" : pct >= 50 ? "warn" : "mute"}" title="How sure NetInventory is from all sources together">${pct}%</span>`);
const PR_SHORT = { snmp: "SNMP", ipp: "IPP", mdns: "mDNS", pjl: "PJL", http: "HTTP", https: "HTTPS", ssdp: "UPnP", ssh: "SSH", telnet: "Telnet",
  ftp: "FTP", smtp: "SMTP", wmi: "WMI", oui: "OUI", ports: "ports", arp: "ARP" };
const prFoundBy = (v, r) => {
  const src = (r.sources || []).length ? r.sources : r.status_source ? [r.status_source] : [];
  const shown = src.filter((x) => x !== "ports" && x !== "arp");
  return `<span class="nowrap" title="${esc(src.map(prSrcLabel).join(", "))}">${prConf(r.confidence)} <span class="small muted">${esc(shown.slice(0, 4).map((x) => PR_SHORT[x] || x).join(" · "))}${shown.length > 4 ? ` +${shown.length - 4}` : ""}</span></span>`;
};
const PR_CARDS = [
  ["", "Printers", "good", () => true],
  ["attention", "Need attention", "bad", (r) => r.status && r.status !== "ready"],
  ["error", "Error", "bad", (r) => r.status === "error"],
  ["service", "Service needed", "bad", (r) => r.status === "service"],
  ["toner_out", "Toner out", "bad", (r) => !!r.toner_out],
  ["toner_low", "Toner almost out", "warn", (r) => !!r.toner_low],
  ["noresp", "Not responding", "warn", (r) => !!r.poll_error],
];
async function loadPrinters() {
  let d;
  try { d = await api("/api/printers"); } catch (e) { $("#prtable").innerHTML = `<p class="muted">${esc(errText(e))}</p>`; return; }
  prView.rows = d.rows;
  PR_SRC = d.source_labels || {};
  Object.assign(ndScan.busy, d.busy || {});
  $("#prnote").textContent = d.rows.length ? `Polled every ${d.every_min} min. Toner almost out at ${d.low_pct}% or less, out at ${d.out_pct}%.` : "";
  renderPrinters();
  $("#prscanall").onclick = () => (prView.rows.length ? ndScanStart(prView.rows.map((r) => r.ip)) : toast("No printers yet: add one by IP, or scan an IP range with SNMP ticked.", true));
  $("#pradd").onsubmit = async (e) => {
    e.preventDefault();
    const t = $("#praddip").value.trim();
    if (!t) return;
    let r;
    try { r = await post("/api/printers/add", { targets: t }); } catch (x) { toast(errText(x), true); return; }
    $("#praddip").value = "";
    toast(r.output);
    r.ips.forEach((ip) => { ndScan.busy[ip] = r.key; });
    ndScanRender();
    ndScanPoll(r.key);
  };
  $("#prtable").onclick = (e) => { const b = e.target.closest("[data-ndscan]"); if (b) { e.stopPropagation(); ndScanStart([b.dataset.ndscan]); } };
  $("#prfind").onsubmit = async (e) => {
    e.preventDefault();
    const q = $("#prfindq").value.trim();
    if (!q) { $("#prfound").innerHTML = ""; return; }
    let f;
    try { f = await api(`/api/printers/find?q=${encodeURIComponent(q)}`); } catch (x) { toast(errText(x), true); return; }
    prShowFound(`Look up “${q}”`, f.printers, f.others, f.as_mac
      ? (f.oui_org ? `MAC maker (OUI ${esc(q.replace(/[^0-9a-f]/gi, "").slice(0, 6).toUpperCase())}): <b>${esc(f.oui_org)}</b>` : "MAC maker unknown or a random (locally administered) MAC") : "");
  };
  $("#prcand").onclick = async () => {
    let c;
    try { c = await api("/api/printers/candidates"); } catch (x) { toast(errText(x), true); return; }
    prShowFound("Possible printers", [], c.rows, "MACs registered to printer makers (Sharp, Lexmark, Kyocera, Brother, Ricoh, Xerox, Zebra…), HP MACs that are not one of the PCs, and printer default names (NPIxxxxxx, BRN…), on switch ports, in ARP tables or DHCP leases, plus addresses a search saw printer signs at. Likely printers are checked on their own every hour; Check looks now.");
  };
  $("#prsettings").onclick = prSettings;
}
function prShowFound(title, printersFound, others, note) {
  const el = $("#prfound");
  el.innerHTML = `<div class="panel prfound"><div class="row"><h3>${esc(title)}</h3><button class="ghost small" id="prfoundx">Close</button></div>
    ${note ? `<p class="small muted">${note}</p>` : ""}
    <div id="prfoundp"></div><div id="prfoundo"></div></div>`;
  $("#prfoundx").onclick = () => { el.innerHTML = ""; };
  if (printersFound.length) {
    table($("#prfoundp"), printersFound, ["status", "name", "vendor", "model", "serial", "ip", "connection"], {
      rowClick: openPrinter, labels: { vendor: "make", ip: "IP / MAC", connection: "switch port" },
      cell: { status: prStatus, ip: prNet, connection: prConn, name: (v, r) => `<a class="link">${esc(v || r.hostname || r.ip)}</a>` } });
  } else if (title.startsWith("Look up")) $("#prfoundp").innerHTML = `<p class="muted">No printer on the list matches.</p>`;
  if (others.length) {
    $("#prfoundo").innerHTML = `<h3>${printersFound.length || title.startsWith("Look up") ? "Not on the printer list" : ""}</h3><div id="prfoundot"></div>`;
    table($("#prfoundot"), others, ["vendor", "mac", "ip", "where", "hostname", "why", "check"], {
      labels: { vendor: "make", where: "switch port", why: "why", check: "" },
      cell: { mac: (v, r) => (v ? `<code>${esc(v)}</code>${r.oui_org ? `<br><span class="small muted">${esc(r.oui_org)}</span>` : ""}` : ""),
        where: (v, r) => (r.switch_port ? portLink(r.switch_name, r.switch_ip, r.switch_port, `${r.switch_name || ""} ${r.switch_port}`) : ""),
        vendor: (v, r) => esc(v || "") + (r.model ? `<br><span class="small">${esc(r.model)}</span>` : ""),
        check: (v, r) => (r.ip ? `<button class="ghost small" data-prcheck="${esc(r.ip)}" title="Look for a printer at ${esc(r.ip)} with every source">Check</button>` : `<span class="small muted" title="No IP known for this MAC">no IP</span>`) } });
    $("#prfoundot").onclick = (e) => { const b = e.target.closest("[data-prcheck]"); if (b) prFindAt(b.dataset.prcheck); };
  } else if (!printersFound.length && !title.startsWith("Look up")) $("#prfoundo").innerHTML = `<p class="muted">None found.</p>`;
}
async function prFindAt(targets) {
  let r;
  try { r = await post("/api/printers/add", { targets }); } catch (x) { toast(errText(x), true); return; }
  toast(r.output);
  r.ips.forEach((ip) => { ndScan.busy[ip] = r.key; });
  ndScanRender();
  ndScanPoll(r.key);
}
async function prSettings() {
  let o;
  try { o = await api("/api/printers/settings"); } catch (x) { toast(errText(x), true); return; }
  const m = Object.assign(document.createElement("div"), { className: "modal" });
  m.innerHTML = `<form class="box"><h3>Printer discovery</h3>
    <p class="small muted">How printers are found and identified, by Printers > Find printers, by IP ranges with Printers ticked and by the printer poll.</p>
    <div class="checks">${o.all_sources.map((x) => `<label class="check"><input type="checkbox" name="src" value="${esc(x.id)}" ${o.sources.includes(x.id) ? "checked" : ""}> ${esc(x.label)}</label>`).join("")}</div>
    <div>Keep an address as a printer from <input name="min" type="number" min="10" max="100" value="${o.min_pct}" style="width:5em;display:inline-block"> % sure
      <div class="small muted">Without the Printer-MIB. One open 9100 port alone is 25%; a printer web page plus 9100 is about 60%.</div></div>
    <label class="check"><input type="checkbox" name="pub" ${o.try_public ? "checked" : ""}> Also try SNMP community “public” (v2c and v1) when the stored credentials don't answer</label>
    <label>Windows print servers to read queues from over WMI (comma separated)<input name="ps" value="${esc(o.print_servers)}" placeholder="PRINT01, PRINT02.corp.example.com"></label>
    <div class="row"><button type="submit">Save</button><button type="button" class="ghost">Cancel</button></div></form>`;
  document.body.appendChild(m);
  m.querySelector(".ghost").onclick = () => m.remove();
  m.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      await post("/api/printers/settings", { min_pct: +f.min.value || 50, sources: [...f.querySelectorAll("[name=src]:checked")].map((x) => x.value),
        print_servers: f.ps.value, try_public: f.pub.checked });
      toast("Printer discovery settings saved");
      m.remove();
    } catch (x) { toast(errText(x), true); }
  };
}
function renderPrinters() {
  const rows = prView.rows;
  $("#prcallout").innerHTML = rows.length ? PR_CARDS.map(([k, l, c, f]) => {
    const n = rows.filter(f).length;
    return `<div class="kpi ${n && k ? c : k ? "" : "good"} ${prView.only === k ? "on" : ""}" data-pronly="${k}" title="${k ? `Show only: ${l.toLowerCase()}` : "Show every printer"}"><div class="v">${n}</div><div class="l">${l}</div></div>`;
  }).join("") : "";
  $("#prcallout").querySelectorAll("[data-pronly]").forEach((el) => el.onclick = () => { prView.only = prView.only === el.dataset.pronly ? "" : el.dataset.pronly; renderPrinters(); });
  const f = PR_CARDS.find((x) => x[0] === prView.only)?.[3] || (() => true);
  const shown = rows.filter(f).sort((a, b) => (PR_RANK[b.status] ?? -1) - (PR_RANK[a.status] ?? -1) || String(a.name || a.ip).localeCompare(String(b.name || b.ip)));
  if (!rows.length) {
    $("#prtable").innerHTML = `<p class="muted">No printers yet. Printers inside an IP range scanned with SNMP (Settings > Scan targets) show up here on their own after the next scan; add others by IP above.</p>`;
    return;
  }
  shown.forEach((r) => { r.toner = (r.supplies || []).filter((s) => s.toner).map((s) => `${s.color || s.name} ${s.pct ?? ""}`).join(" "); r.connection = `${r.switch_name || ""} ${r.switch_port || ""}`; });
  shown.forEach((r) => { r.found_by = (r.sources || []).map(prSrcLabel).join(" "); });
  table($("#prtable"), shown, ["status", "name", "vendor", "model", "serial", "toner", "status_detail", "ip", "connection", "location", "found_by", "page_count", "last_polled", "scan"],
    { filterEl: $("#prfilter"), rowTitle: "Show this printer's supplies, alerts, connection and how it was identified", rowClick: openPrinter,
      labels: { vendor: "make", status_detail: "why", ip: "IP / MAC", connection: "switch port", found_by: "found by", page_count: "pages", last_polled: "last polled", scan: "" },
      cell: { status: prStatus, toner: tonerCell, ip: prNet, connection: prConn, found_by: prFoundBy,
        name: (v, r) => { const h = r.hostname || r.dhcp_name; return `<a class="link">${esc(v || h || r.ip)}</a>${h && v && h.toLowerCase() !== v.toLowerCase() ? `<br><span class="small muted" title="Hostname">${esc(h)}</span>` : ""}`; },
        status_detail: (v) => `<div class="prwhy">${esc(v || "")}</div>`,
        page_count: (v) => (v != null ? Number(v).toLocaleString() : ""),
        scan: (v, r) => `<span data-ndcell="${esc(r.ip)}" class="nowrap">${ndScanCell(r.ip)}</span>` } });
}
const PR_RANK = { ready: 0, warning: 1, service: 2, error: 3 };
function openPrinter(r) {
  const sev = { 1: "other", 3: "critical", 4: "warning", 5: "warning" };
  drawer(`<h2>${esc(r.name || r.hostname || r.ip)} ${prStatus(r.status, r)}</h2>
    <div class="summary"><div class="panel">
      ${kvRow("Why", esc(r.status_detail))}${kvRow("Front panel", r.display ? `<code>${esc(r.display)}</code>` : "")}
      ${kvRow("Model", esc(r.model))}${kvRow("Make", esc(r.vendor))}${kvRow("Serial number", r.serial ? `<code>${esc(r.serial)}</code>` : "")}
      ${kvRow("Pages printed", r.page_count != null ? Number(r.page_count).toLocaleString() : "")}${kvRow("Location", esc(r.location))}
      ${kvRow("Status since", esc(fmtDate(r.status_since)))}${kvRow("Last polled", esc(fmtDate(r.last_polled)))}
      ${kvRow("Last poll failed", r.poll_error ? `<span class="small">${esc(r.poll_error)}</span>` : "")}
    </div></div>
    <h3>Network</h3>
    <div class="summary"><div class="panel">
      ${kvRow("IP address", prNet(null, { ip: r.ip }))}${kvRow("MAC address", r.mac ? `<code>${esc(r.mac)}</code>` : "")}
      ${kvRow("Hostname", esc(r.hostname))}${kvRow("DHCP name", esc(r.dhcp_name))}
      ${kvRow("Switch port", prConn(null, r))}${kvRow("Port description", esc(r.port_alias))}
    </div></div>
    <h3>Supplies</h3><div id="prsup"></div>
    <h3>Alerts on the printer</h3><div id="pralerts"></div>
    <h3>Identification ${prConf(r.confidence)}</h3>
    <p class="small muted">Each value is what most sources agree on, weighted by how reliable the source is; its % is how sure that is.
      ${(r.other_ips || []).length ? `The same printer also answers at ${esc(r.other_ips.join(", "))}.` : ""}</p>
    <div id="prident"></div>
    <h3>What each source said</h3><div id="prev"><p class="muted">Loading…</p></div>
    <p id="prscanbox"><span data-ndcell="${esc(r.ip)}">${ndScanCell(r.ip)}</span>
      <button class="ghost small" id="prrefind" title="Look at this address again with every source (IPP, Bonjour, JetDirect, web page, UPnP, banners, print servers)">Identify again</button></p>
    <h3>Web console</h3><div id="prweb"></div>`);
  const F = { vendor: "Make", model: "Model", serial: "Serial number", mac: "MAC address", name: "Name", uuid: "UUID", location: "Location" };
  const idr = Object.entries(F).filter(([k]) => (r.identity || {})[k]).map(([k, l]) => ({ field: l, ...(r.identity[k]) }));
  if (idr.length) table($("#prident"), idr, ["field", "value", "pct", "sources", "others"], {
    labels: { pct: "sure", sources: "from", others: "other answers" },
    cell: { value: (v) => `<code>${esc(v)}</code>`, pct: (v) => prConf(v), sources: (v) => esc((v || []).map(prSrcLabel).join(", ")),
      others: (v) => esc((v || []).map((o) => `${o.value} (${o.sources.map(prSrcLabel).join(", ")})`).join("; ")) } });
  else $("#prident").innerHTML = `<p class="muted">Not identified yet: use Identify again.</p>`;
  api(`/api/printers/evidence?ip=${encodeURIComponent(r.ip)}`).then((e) => {
    if (!e.evidence.length) { $("#prev").innerHTML = `<p class="muted">Nothing stored yet (found by an older version's SNMP poll). Use Identify again.</p>`; return; }
    table($("#prev"), e.evidence, ["label", "printer", "detail", "seen"], {
      labels: { label: "source", printer: "says printer", seen: "when" },
      cell: { printer: (v) => (v ? `${v}%` : `<span class="muted">no</span>`), detail: (v) => `<span class="small">${esc(v || "")}</span>` } });
  }).catch((x) => { $("#prev").innerHTML = `<p class="muted">${esc(errText(x))}</p>`; });
  $("#prrefind").onclick = () => prFindAt(r.ip);
  webConsole($("#prweb"), r.ip);
  table($("#prsup"), r.supplies || [], ["name", "kind", "level_bar", "flag"], {
    labels: { level_bar: "left" },
    cell: { level_bar: (v, s) => `<div class="toner">${tonerRow({ ...s, name: s.name })}</div>`,
      flag: (v) => (v ? `<span class="pill ${v === "out" || v === "full" ? "bad" : "warn"}">${esc(v)}</span>` : "") } });
  const al = r.alerts || [];
  if (al.length) table($("#pralerts"), al, ["severity", "code", "text"], { cell: { severity: (v) => esc(sev[v] || v) } });
  else $("#pralerts").innerHTML = `<p class="muted">None.</p>`;
  $("#prscanbox").onclick = (e) => { const b = e.target.closest("[data-ndscan]"); if (b) ndScanStart([b.dataset.ndscan]); };
}
// ------------------------------------------------------------ a device's own web console (webconsole.py)
// Reads the device's web page through the server (status, model, supply levels), and shows the page itself inside the
// details pane when the device allows framing and the browser can load it (an https NetInventory can't frame an http page).
async function webConsole(el, ip, fresh = false) {
  if (!el || !ip) return;
  el.innerHTML = `<p class="muted small">Looking for a web console at ${esc(ip)}…</p>`;
  let w;
  try { w = await api(`/api/webconsole?ip=${encodeURIComponent(ip)}${fresh ? "&fresh=1" : ""}`); } catch (x) { el.innerHTML = `<p class="muted small">${esc(errText(x))}</p>`; return; }
  if (!w.found) { el.innerHTML = `<p class="muted small">${esc(w.message)}</p>`; return; }
  const mixed = location.protocol === "https:" && w.scheme === "http";
  const canEmbed = w.embed && !mixed;
  const why = !w.embed ? "The device doesn't allow its page to be shown inside another site, so open it in a new tab."
    : mixed ? "NetInventory is on HTTPS and the device's page is plain HTTP, which browsers won't show inside an HTTPS page: open it in a new tab." : "";
  const sup = (w.supplies || []).map((x) => `<div class="small">${esc(x.name)} <b>${x.pct}%</b></div>`).join("");
  el.innerHTML = `<div class="summary"><div class="panel">
      ${kvRow("Page", `<a class="link" href="${esc(w.url)}" target="_blank" rel="noopener">${esc(w.url)}</a>${w.other_url ? ` <span class="small muted">(also <a class="link" href="${esc(w.other_url)}" target="_blank" rel="noopener">${esc(w.other_url.split(":")[0].toUpperCase())}</a>)</span>` : ""}`)}
      ${kvRow("Title", esc(w.title))}${kvRow("Status shown", (w.status || []).map((x) => `<span class="pill ${/ready|idle|online|printing|sleep|sav/i.test(x) ? "good" : "warn"}">${esc(x)}</span>`).join(" "))}
      ${kvRow("Make", esc(w.vendor))}${kvRow("Model", esc(w.model))}${kvRow("Serial number", w.serial ? `<code>${esc(w.serial)}</code>` : "")}
      ${kvRow("Supplies", sup)}${kvRow("Web server", esc(w.server))}
      ${kvRow("Sign-in", w.login ? "Some pages ask for the device's admin password" : "")}
    </div></div>
    <p class="row"><a class="btn" href="${esc(w.url)}" target="_blank" rel="noopener">Open in a new tab</a>
      ${canEmbed ? `<button class="ghost small" data-wcwide>Wider</button>` : ""}
      <button class="ghost small" data-wcfresh>Read again</button>
      <span class="small muted">${esc(why)}</span></p>
    ${canEmbed ? `<iframe class="webconsole" src="${esc(w.url)}" title="Web console of ${esc(ip)}" referrerpolicy="no-referrer"
        sandbox="allow-scripts allow-forms allow-same-origin allow-popups allow-downloads"></iframe>` : ""}
    ${!canEmbed && w.summary ? `<details><summary class="small">What the page says</summary><pre class="small wcsummary">${esc(w.summary)}</pre></details>` : ""}`;
  el.querySelector("[data-wcfresh]").onclick = () => webConsole(el, ip, true);
  const wide = el.querySelector("[data-wcwide]");
  if (wide) wide.onclick = () => { const d = document.querySelector(".drawer-inner"); d.classList.toggle("wide"); wide.textContent = d.classList.contains("wide") ? "Narrower" : "Wider"; };
}
function openWebConsole(ip, name) {
  drawer(`<h2>${esc(name || ip)} <span class="pill mute">web console</span></h2><div id="wconly"></div>`);
  webConsole($("#wconly"), ip);
}
// ------------------------------------------------------------ other devices: every MAC, its maker and likely type
const mdView = { rows: [], only: "", types: {} };
const MD_PILL = { printer: "warn", phone: "good", tablet: "good", voip_phone: "good", computer: "good", server: "good", vm: "mute",
  network: "mute", camera: "mute", medical: "bad", av: "mute", ups: "mute", iot: "mute", other: "mute", unknown: "mute" };
const mdType = (v, r) => `<span class="pill ${MD_PILL[v] || "mute"}" title="${esc(r.why || "")}">${esc(r.type_label || v || "")}</span>${r.pct ? ` <span class="small muted" title="How sure">${r.pct}%</span>` : ""}`;
async function loadMacDevices() {
  let d;
  try { d = await api("/api/macdevices"); } catch (e) { $("#mdtable").innerHTML = `<p class="muted">${esc(errText(e))}</p>`; return; }
  mdView.rows = d.rows;
  mdView.types = d.types || {};
  mdView.settings = d;
  const vl = d.vendor_list || {};
  $("#mdnote").textContent = `MAC makers: ${vl.source || ""}${vl.dated ? `, ${fmtDate(vl.dated).slice(0, 10)}` : ""}${vl.prefixes ? `, ${Number(vl.prefixes).toLocaleString()} prefixes` : ""}.`
    + (d.auto_printers ? " Likely printers are checked every hour." : " Automatic printer checks are off.");
  renderMacDevices();
  $("#mdhunt").onclick = async () => {
    let r;
    try { r = await post("/api/macdevices/hunt", {}); } catch (x) { toast(errText(x), true); return; }
    toast(r.started ? `Checking ${r.ips.length} likely printer${r.ips.length === 1 ? "" : "s"}: they show under Printers when found.` : r.output);
    if (r.started) { r.ips.forEach((ip) => { ndScan.busy[ip] = r.key; }); ndScanPoll(r.key); }
  };
  $("#mdlookup").onsubmit = async (e) => {
    e.preventDefault();
    const q = $("#mdlookupq").value.trim();
    if (!q) { $("#mdfound").innerHTML = ""; return; }
    let r;
    try { r = await api(`/api/macdevices/lookup?mac=${encodeURIComponent(q)}`); } catch (x) { toast(errText(x), true); return; }
    $("#mdfound").innerHTML = `<div class="panel prfound"><div class="row"><h3>${esc(q)}</h3><button class="ghost small" id="mdfoundx">Close</button></div>
      ${kvRow("Registered to (IEEE)", r.oui_org ? `<b>${esc(r.oui_org)}</b>` : r.random_mac ? "nobody: a randomised (locally administered) MAC" : "not in the IEEE registry")}
      ${kvRow("Maker", esc(r.maker || ""))}${kvRow("Usually", r.type !== "unknown" ? `${mdType(r.type, r)}` : "")}
      ${kvRow("Why", esc((r.why || []).join("; ")))}</div>`;
    $("#mdfoundx").onclick = () => { $("#mdfound").innerHTML = ""; };
  };
  $("#mdsettings").onclick = mdSettings;
}
function renderMacDevices() {
  const rows = mdView.rows;
  const counts = {};
  rows.forEach((r) => { counts[r.type || "unknown"] = (counts[r.type || "unknown"] || 0) + 1; });
  const order = Object.keys(mdView.types).filter((t) => counts[t]);
  $("#mdcallout").innerHTML = rows.length ? [["", "All", rows.length], ...order.map((t) => [t, mdView.types[t], counts[t]])].map(([k, l, n]) =>
    `<div class="kpi ${mdView.only === k ? "on" : ""} ${k === "printer" ? "warn" : ""}" data-mdonly="${k}" title="${k ? `Show only: ${esc(l)}` : "Show every device"}"><div class="v">${n}</div><div class="l">${esc(l)}</div></div>`).join("") : "";
  $("#mdcallout").querySelectorAll("[data-mdonly]").forEach((el) => el.onclick = () => { mdView.only = mdView.only === el.dataset.mdonly ? "" : el.dataset.mdonly; renderMacDevices(); });
  const shown = rows.filter((r) => !mdView.only || (r.type || "unknown") === mdView.only);
  shown.forEach((r) => { r.port = r.switch_port ? `${r.switch_name || ""} ${r.switch_port}` : ""; });
  if (!rows.length) {
    $("#mdtable").innerHTML = `<p class="muted">No MAC addresses yet. They come from switch MAC tables and router ARP tables (IP ranges scanned with SNMP), DHCP leases and the wireless controller.</p>`;
    return;
  }
  table($("#mdtable"), shown, ["type", "maker", "hostname", "ip", "mac", "port", "sources", "probe_result", "last_seen"], {
    filterEl: $("#mdfilter"), sort: "type",
    labels: { hostname: "name", ip: "IP", mac: "MAC", port: "switch port", sources: "seen in", probe_result: "printer check", last_seen: "last seen" },
    cell: { type: mdType,
      maker: (v, r) => `${esc(v || "")}${r.oui_org && r.oui_org !== v ? `<br><span class="small muted">${esc(r.oui_org)}</span>` : ""}${r.random_mac ? `${v ? "<br>" : ""}<span class="small muted" title="Locally administered MAC: phones, tablets and laptops make one up per Wi-Fi network, so it has no maker">random MAC</span>` : ""}`,
      ip: (v) => (v ? `<a class="link" href="http://${esc(v)}/" target="_blank" rel="noopener" title="Open its web page">${esc(v)}</a>` : ""),
      mac: (v) => `<code class="small">${esc(v)}</code>`,
      port: (v, r) => (r.switch_port ? portLink(r.switch_name, r.switch_ip, r.switch_port, v) : ""),
      probe_result: (v, r) => (String(r.why || "").startsWith("on the Printers list") ? `<span class="small">on the Printers list</span>` : v ? `<span class="small" title="${esc(fmtDate(r.probed))}">${esc(v)}</span>` : r.type === "printer" ? `<button class="ghost small" data-prcheck="${esc(r.ip || "")}" ${r.ip ? "" : "disabled title=\"No IP known\""}>Check</button>` : "") } });
  $("#mdtable").onclick = (e) => { const b = e.target.closest("[data-prcheck]"); if (b && b.dataset.prcheck) { e.stopPropagation(); prFindAt(b.dataset.prcheck); } };
}
async function mdSettings() {
  const o = mdView.settings || {};
  const vl = o.vendor_list || {};
  const m = Object.assign(document.createElement("div"), { className: "modal" });
  m.innerHTML = `<form class="box"><h3>MAC makers and device types</h3>
    <p class="small muted">Makers come from the IEEE Registration Authority, which assigns every MAC prefix (MA-L, MA-M, MA-S and IAB blocks):
      the only complete, authoritative source. Now using: ${esc(vl.source || "")}${vl.dated ? `, ${esc(fmtDate(vl.dated))}` : ""}${vl.prefixes ? `, ${Number(vl.prefixes).toLocaleString()} prefixes` : ""}.
      ${vl.error ? `<br><span class="bad">Last download: ${esc(vl.error)}</span>` : ""}</p>
    <label class="check"><input type="checkbox" name="vendor" ${o.auto_vendor !== false ? "checked" : ""}> Download the IEEE registry from standards-oui.ieee.org every ${vl.refresh_days || 30} days</label>
    <label class="check"><input type="checkbox" name="auto" ${o.auto_printers !== false ? "checked" : ""}> Check likely printers for a printer every hour (printer makers' MACs, HP MACs that aren't one of the PCs, printer default names like NPIxxxxxx). Each address at most once a week.</label>
    <div class="row"><button type="submit">Save</button><button type="button" class="ghost" id="mdupd">Update the IEEE registry now</button><button type="button" class="ghost" id="mdcancel">Cancel</button></div></form>`;
  document.body.appendChild(m);
  m.querySelector("#mdcancel").onclick = () => m.remove();
  m.querySelector("#mdupd").onclick = async (e) => {
    e.target.disabled = true;
    try { const r = await post("/api/macvendor/update", {}); toast(r.message, !r.ok); if (r.ok) { m.remove(); loadMacDevices(); } } catch (x) { toast(errText(x), true); }
    e.target.disabled = false;
  };
  m.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await post("/api/macdevices/settings", { auto_printers: e.target.auto.checked, auto_vendor: e.target.vendor.checked });
      toast("Saved"); m.remove(); loadMacDevices();
    } catch (x) { toast(errText(x), true); }
  };
}
loaders.network = async () => {
  const [all, sc] = await Promise.all([post("/api/query", { dataset: "v_network_devices" }), api("/api/network-devices/scan").catch(() => ({ busy: {} }))]);
  const nd = { ...all, rows: all.rows.filter((r) => r.kind !== "printer") };   // printers have their own section above
  ndScan.busy = { ...sc.busy };
  loadPrinters();
  loadMacDevices();
  new Set(Object.values(ndScan.busy)).forEach(ndScanPoll);     // scans started earlier or by someone else
  $("#ndscanall").onclick = () => ndScanStart(null);
  $("#ndtable").onclick = (e) => {
    const w = e.target.closest("[data-webc]");
    if (w) { e.stopPropagation(); openWebConsole(w.dataset.webc, w.dataset.webn); return; }
    const b = e.target.closest("[data-ndscan]"); if (b) { e.stopPropagation(); ndScanStart([b.dataset.ndscan]); }
  };
  // Switch ports load for one switch at a time: picked in the drop-down or clicked under Network devices.
  const sel = $("#spswitch");
  const keep = sel.value;
  sel.innerHTML = `<option value="">Pick a switch…</option>` + nd.rows.slice().sort((a, b) => String(a.sysname || a.ip).localeCompare(String(b.sysname || b.ip)))
    .map((x) => `<option value="${esc(x.ip)}">${esc(x.sysname || x.ip)}${x.sysname ? ` (${esc(x.ip)})` : ""}</option>`).join("");
  sel.value = nd.rows.some((x) => x.ip === keep) ? keep : "";
  const showPorts = async () => {
    const ip = sel.value;
    if (!ip) { $("#sptable").innerHTML = `<p class="muted">Pick a switch above, or click one under Network devices, to see its ports.</p>`; return; }
    $("#sptable").innerHTML = `<p class="muted">Loading ports…</p>`;
    let d;
    try { d = await api(`/api/switch-ports?switch_ip=${encodeURIComponent(ip)}`); } catch (e) { $("#sptable").innerHTML = `<p class="muted">${esc(errText(e))}</p>`; return; }
    if (sel.value !== ip) return;              // picked another switch while this one loaded
    const nowMacs = d.macs.filter((m) => m.current).length;
    const pkey = (p) => String(p ?? "").trim().toLowerCase();
    const known = new Set(d.ports.map((r) => pkey(r.port)));
    const stray = d.macs.filter((m) => !known.has(pkey(m.port)));
    const summary = `<p class="muted small" id="spsummary">${d.port_map_rows} devices on this switch in the port map · ${nowMacs} MAC addresses on access ports at the last scan${d.macs.length > nowMacs ? `, ${d.macs.length - nowMacs} seen there before` : ""}, ${d.uplink_macs} on uplinks${stray.length ? ` · ${stray.length} on ports not in the list below` : ""}${d.switch?.poll_note ? ` · ${esc(d.switch.poll_note)}` : ""}${d.port_map?.error ? ` · <span class="pill bad">port map error</span> ${esc(d.port_map.error)}` : ""}</p>`;
    const byPort = {};
    d.macs.forEach((m) => (byPort[pkey(m.port)] ||= []).push(m));
    d.ports.forEach((r) => {
      const all = byPort[pkey(r.port)] || [];
      const now = all.filter((m) => m.current);
      r._devs = (now.length ? now : all.slice(0, 1)).sort((a, b) => DEV_ORDER(a) - DEV_ORDER(b));
      r._old = !now.length && all.length > 0;
      r.plugged_in = all.map((m) => [devLabel(m), m.mac, macVendor(m.mac)].join(" ")).join(" ");   // for the filter box
    });
    table($("#sptable"), d.ports,
      ["port", "alias", "status", "last_active", "plugged_in", "mac_count", "speed_mbps", "vlan", "port_type", "neighbor"],
      { filterEl: $("#spfilter"), rowTitle: "Show everything on this port", rowClick: (r) => openPort(r.switch_ip, r.port),
        labels: { last_active: "last active", plugged_in: "plugged in", mac_count: "MACs", port_type: "type", neighbor: "neighbor (LLDP/CDP)", speed_mbps: "Mb/s" },
        cell: { status: portStatus, last_active: lastActive,
          port: (v, r) => portLink(r.switch_name, r.switch_ip, v), port_type: portType, neighbor: neighborCell, plugged_in: pluggedIn } });
    $("#sptable").insertAdjacentHTML("afterbegin", summary);
    if (stray.length) {     // never hide a device: list what didn't line up with a port row
      const box = document.createElement("div");
      $("#sptable").append(Object.assign(document.createElement("h3"), { textContent: "Seen on ports not listed above" }), box);
      table(box, stray, ["port", "hostname", "ip", "mac", "last_seen"], { cell: { hostname: (v, r) => devCell(r), mac: macCell } });
    }
  };
  const pickSwitch = (ip) => { sel.value = ip; $("#spfilter").value = ""; showPorts(); $("#spheading").scrollIntoView({ behavior: "smooth", block: "start" }); };
  sel.onchange = showPorts;
  $("#pmfind").onsubmit = (e) => { e.preventDefault(); findOnPorts($("#pmq").value); };
  $("#pmtable").onclick = (e) => { const a = e.target.closest("[data-pick]"); if (a) { e.stopPropagation(); pickSwitch(a.dataset.pick); } };
  table($("#ndtable"), nd.rows, ["sysname", "ip", "vendor", "location", "port_count", "mac_count", "uptime_s", "last_polled", "scan", "web", "poll_note", "poll_error"],
    { rowTitle: "Show this switch's ports", rowClick: (r) => pickSwitch(r.ip),
      cell: { web: (v, r) => `<button class="ghost small" data-webc="${esc(r.ip)}" data-webn="${esc(r.sysname || r.ip)}" title="The device's own web page">Web console</button>`,
        scan: (v, r) => `<span data-ndcell="${esc(r.ip)}" class="nowrap">${ndScanCell(r.ip)}</span>`, uptime_s: (v) => (v ? `${Math.floor(v / 86400)} days` : ""),
        mac_count: (v, r) => (v ? esc(v) : r.last_polled ? `<span class="pill bad" title="No MAC addresses learned from this switch: see the MAC table note">0</span>` : ""),
        poll_note: (v) => `<span class="small">${esc(v)}</span>`, sysname: (v, r) => `<a class="link">${esc(v || r.ip)}</a>` },
      labels: { uptime_s: "uptime", port_count: "ports", mac_count: "MACs", scan: "", web: "", poll_note: "MAC table (last scan)" } });
  ndScanRender();
  showPorts();
};

// ------------------------------------------------------------ report builder
let datasets = [];
const OPS = [["eq", "equals"], ["ne", "not equal"], ["contains", "contains"], ["not_contains", "doesn't contain"],
  ["lt", "<"], ["le", "≤"], ["gt", ">"], ["ge", "≥"], ["empty", "is empty"], ["not_empty", "is not empty"]];
loaders.reports = async () => {
  loadLibrary();
  if (!datasets.length) {
    datasets = await api("/api/datasets");
    $("#dataset").innerHTML = datasets.map((d) => `<option value="${d.name}">${esc(d.label)}</option>`).join("");
    $("#dataset").onchange = () => setSpec({ dataset: $("#dataset").value });
    setSpec({ dataset: "v_devices", fields: ["hostname", "os", "last_user", "switch_port", "c_free_gb"] });
  }
  const reps = await api("/api/reports");
  const tag = (r) => (r.builtin ? "" : r.mine ? (r.shared ? ` <span class="pill mute small" title="You saved it; everyone sees it">shared</span>` : "")
    : ` <span class="pill mute small" title="${r.owner ? `Shared by ${esc(r.owner)}` : "Saved before reports were per user: everyone sees it"}">shared</span>`);
  $("#reportlist").innerHTML = reps.map((r) => `<li data-id="${r.id}"><span>${esc(r.name)}${tag(r)}</span>${r.editable ? `<span class="x" data-del="${r.id}">×</span>` : ""}</li>`).join("");
  $("#reportlist").querySelectorAll("li").forEach((li) => li.onclick = (e) => {
    const r = reps.find((x) => x.id === li.dataset.id);
    if (e.target.dataset.del) { api(`/api/reports/${r.id}`, { method: "DELETE" }).then(loaders.reports); return; }
    setSpec(r.spec); $("#rname").value = r.builtin || !r.editable ? "" : r.name; $("#rshared").checked = !!(r.mine && r.shared); runReport();
  });
};
const cols = () => datasets.find((d) => d.name === $("#dataset").value)?.columns || [];
function setSpec(spec) {
  $("#dataset").value = spec.dataset;
  const c = cols(), sel = spec.fields?.length ? spec.fields : c;
  $("#fields").innerHTML = c.map((f) => `<label><input type="checkbox" value="${f}" ${sel.includes(f) ? "checked" : ""}> ${f}</label>`).join("");
  $("#sort").innerHTML = `<option value="">(none)</option>` + c.map((f) => `<option ${spec.sort === f ? "selected" : ""}>${f}</option>`).join("");
  $("#desc").checked = !!spec.desc;
  $("#filters").innerHTML = "";
  (spec.filters || []).forEach(addFilter);
  $("#result").innerHTML = "";
  $("#resbar").hidden = true;
}
function addFilter(f = {}) {
  const row = document.createElement("div");
  row.className = "filter";
  row.innerHTML = `<select class="ff">${cols().map((c) => `<option ${f.field === c ? "selected" : ""}>${c}</option>`).join("")}</select>
    <select class="fo">${OPS.map(([k, l]) => `<option value="${k}" ${f.op === k ? "selected" : ""}>${l}</option>`).join("")}</select>
    <input class="fv" value="${esc(f.value ?? "")}" placeholder="value"><button class="ghost">×</button>`;
  row.querySelector("button").onclick = () => row.remove();
  $("#filters").appendChild(row);
}
$("#addfilter").onclick = () => addFilter();
const spec = () => ({
  dataset: $("#dataset").value,
  fields: [...document.querySelectorAll("#fields input:checked")].map((i) => i.value),
  filters: [...document.querySelectorAll(".filter")].map((r) => ({ field: $(".ff", r).value, op: $(".fo", r).value, value: $(".fv", r).value })),
  sort: $("#sort").value || null, desc: $("#desc").checked, limit: 5000,
});
async function runReport() {
  try {
    const r = await post("/api/query", spec());
    table($("#result"), r.rows, r.columns, { cell: { hostname: hostLink, username: userLink } });
    $("#resbar").innerHTML = "";
    listButton($("#resbar"), r.rows, r.rows.length ? spec() : null, $("#rname").value.trim() || "Report");
    $("#resbar").hidden = !$("#resbar").children.length;
  } catch (e) { $("#resbar").hidden = true; $("#result").innerHTML = `<p class="pill bad">${esc(e.message)}</p>`; }
}
$("#run").onclick = runReport;
$("#csv").onclick = () => download("/api/export/csv", spec());
$("#xlsx").onclick = () => download("/api/export/xlsx", spec());
$("#save").onclick = async () => {
  const name = $("#rname").value.trim();
  if (!name) { $("#rname").focus(); return; }
  try { await post("/api/reports", { name, spec: spec(), shared: $("#rshared").checked }); toast($("#rshared").checked ? "Saved and shared with everyone." : "Saved. Only you see it."); loaders.reports(); }
  catch (e) { toast(errText(e), true); }
};

// ------------------------------------------------------------ standard report library
let library = [], libCurrent = null;
document.querySelectorAll("#reptabs button").forEach((b) => b.onclick = () => repTab(b.dataset.rtab));
function repTab(t) {
  document.querySelectorAll("#reptabs button").forEach((b) => b.classList.toggle("active", b.dataset.rtab === t));
  $("#replib").hidden = t !== "library"; $("#repbuilder").hidden = t !== "builder";
}
async function loadLibrary() {
  if (!library.length) library = await api("/api/library");
  const f = $("#libfilter").value.toLowerCase();
  const cats = [...new Set(library.map((r) => r.category))];
  $("#libcats").innerHTML = cats.map((c) => {
    const items = library.filter((r) => r.category === c && (!f || (r.name + " " + c).toLowerCase().includes(f)));
    return items.length ? `<h3>${esc(c)}</h3><ul>${items.map((r) => `<li data-lib="${r.id}" class="${r.id === libCurrent ? "active" : ""}"><span>${esc(r.name)}</span></li>`).join("")}</ul>` : "";
  }).join("") || `<p class="muted">No report matches.</p>`;
  $("#libcats").querySelectorAll("[data-lib]").forEach((li) => li.onclick = () => runLibrary(li.dataset.lib));
}
$("#libfilter").oninput = loadLibrary;
async function runLibrary(id) {
  libCurrent = id; loadLibrary();
  const meta = library.find((r) => r.id === id);
  $("#libtitle").innerHTML = `<div class="libbar"><b>${esc(meta.name)}</b><span class="muted">${esc(meta.category)}</span></div>`;
  $("#libresult").innerHTML = `<p class="muted">Running…</p>`;
  try {
    const r = await api(`/api/library/${id}`);
    $("#libtitle").innerHTML = `<div class="libbar"><b>${esc(meta.name)}</b><span class="muted">${r.truncated ? `first ${r.truncated} rows (export for all)` : `${r.rows.length} row${r.rows.length === 1 ? "" : "s"}`}</span>
      ${exportLinks(`/api/library/${id}/export`)}${meta.kind === "spec" ? ` <button class="ghost" id="tobuilder">Open in report builder</button>` : ""}</div>`;
    const libBar = $("#libtitle .libbar");
    if (meta.drill) {
      // Summary report: each row (an OS, a model, an app...) opens the Computers list narrowed to the PCs it counts.
      const n = meta.drill.count;
      table($("#libresult"), r.rows, r.columns, { cell: { ...LINKS, [n]: (v) => `<a class="link">${esc(v)} ›</a>` },
        rowTitle: "Show these computers in the Devices list", rowClick: (row) => drillLibrary(id, row) });
      libBar.insertAdjacentHTML("beforeend", `<span class="muted small">Click a row to list those computers.</span>`);
    } else {
      table($("#libresult"), r.rows, r.columns, { cell: LINKS });
      listButton(libBar, r.rows, meta.spec, meta.name);
    }
    if ($("#tobuilder")) $("#tobuilder").onclick = async () => { repTab("builder"); await loaders.reports(); setSpec(meta.spec); $("#rname").value = ""; runReport(); };
  } catch (e) { $("#libresult").innerHTML = `<p class="pill bad">${esc(e.message)}</p>`; }
}

async function drillLibrary(id, row) {
  try {
    const d = await post(`/api/library/${id}/drill`, { row });
    if (!d.filters.length) return toast("No computers match this row any more.", true);
    showComputers(d.filters, d.title);
  } catch (e) { toast(errText(e), true); }
}
// "Show in Computers list" for a report whose rows are computers: a report on v_devices passes its own filters
// (so the list stays live and pages past 2000 rows); any other report passes the host names it returned.
function listButton(bar, rows, sp, title) {
  const hosts = [...new Set(rows.map((r) => r.hostname).filter(Boolean))];
  const direct = sp?.dataset === "v_devices";
  if (!bar || (!direct && !hosts.length)) return;
  bar.insertAdjacentHTML("beforeend", `<button class="ghost" data-tolist>Show ${direct ? "" : hosts.length + " "}in Devices list</button>`);
  bar.querySelector("[data-tolist]").onclick = () => showComputers(direct
    ? (sp.filters || []).filter((f) => f.field && (f.value !== "" || ["empty", "not_empty"].includes(f.op)))
    : [{ field: "hostname", op: "in", value: hosts }], title);
}

// ------------------------------------------------------------ settings: credentials, scan targets, schedule, DameWare
const KIND = { windows: "Windows / AD (LDAP + WinRM)", snmp2: "SNMP v2c", snmp3: "SNMP v3" };
const IPM = { ping: "Ping sweep: find which addresses are up, and mark known PCs online or offline",
  snmp: "SNMP: poll switches and routers (needs an SNMP credential)",
  winrm: "WinRM sweep: find Windows PCs on port 5985 for the PC inventory (needs a Windows credential)",
  printers: "Printers: find printers by SNMP (v2c, v1), IPP, Bonjour/mDNS, JetDirect, web page, UPnP, SSH/Telnet/FTP/SMTP banners and print servers (WMI), and identify make, model, serial and MAC" };
const IPM_SHORT = { ping: "ping", snmp: "SNMP", winrm: "WinRM sweep", printers: "Printers" };
const TKIND = { ad_domain: "Whole AD domain", ad_computer_path: "AD OU of computers", ad_user_path: "AD OU of users", ip_range: "IP range" };
const THELP = {
  ad_domain: ["corp.example.com", "The whole domain: tick below whether to read its computers, its users or both. Domain controllers are always read. To scan only part of AD, pick an OU instead."],
  ad_computer_path: ["corp.example.com/Sites/Office/PCs", "Only computers in this OU and the OUs below it are imported and scanned over WinRM. No users are read. Type the path as Active Directory Users and Computers shows it (domain/OU/OU), or a DN like OU=PCs,OU=Office,OU=Sites,DC=corp,DC=example,DC=com."],
  ad_user_path: ["corp.example.com/Staff/Office", "Only user accounts in this OU and the OUs below it are imported. No computers are read. Path as domain/OU/OU, or a DN like OU=Office,OU=Staff,DC=corp,DC=example,DC=com."],
  ip_range: ["10.0.0.0/24, 10.1.0.1-10.1.0.50", "Tick below what runs on these addresses. Only the ticked methods run, and each needs its credential."],
};
let creds = [], svcAccount = null;
// credential id 0 = the Windows account NetInventory runs as (no stored password)
const svcCred = () => ({ id: 0, name: "This server's own account", kind: "service", username: svcAccount?.account || "" });
const credName = (i) => i === 0 ? "This server's own account" : creds.find((c) => c.id === i)?.name || `#${i}`;
// ------------------------------------------------------------ Settings > Data retention
function showRetention(d) {
  table($("#rettable"), d.tables, ["label", "rows", "days"], {
    labels: { label: "History", rows: "rows now", days: "keep (days)" },
    cell: { rows: (v) => v == null ? "" : Number(v).toLocaleString(),
      days: (v, r) => `<input name="${esc(r.key)}" type="number" min="0" max="3650" value="${v}" style="width:5.5em" title="Default ${r.default}; 0 = forever">` } });
  $("#retlast").textContent = d.last_run ? `Last clean-up ${fmtDate(utcLocal(d.last_run))}: ${d.last_result || ""}` : "";
}
async function loadRetention() { try { showRetention(await api("/api/retention")); } catch {} }
$("#retform").onsubmit = async (e) => {
  e.preventDefault();
  const days = Object.fromEntries([...new FormData(e.target)].map(([k, v]) => [k, +v]));
  try { showRetention(await api("/api/retention", { method: "PUT", body: JSON.stringify({ days }) })); toast("Saved. Applied at the next clean-up (daily)."); }
  catch (er) { toast(errText(er), true); }
};
$("#retrun").onclick = async () => {
  if (!await confirmBox("Remove the rows older than these limits now? They can't be brought back.")) return;
  try { showRetention(await post("/api/retention/run", {})); toast("Clean-up finished."); } catch (er) { toast(errText(er), true); }
};
loaders.settings = async () => {
  loadUpdate(); loadAuth(); loadExclusions(); loadTls(); loadAgents(); loadRc(); loadJira(); loadIntune(); loadWlc(); loadRetention();
  const [c, t, s, sa] = await Promise.all([api("/api/credentials"), api("/api/targets"), api("/api/settings"), api("/api/service-account").catch(() => null)]);
  creds = c; appSettings = s; svcAccount = sa; loadCatalog();
  $("#dhcpform")["dhcp:servers"].value = s["dhcp:servers"] || "";
  if (sa && $("#svcacct")) $("#svcacct").textContent = sa.account;
  table($("#credtable"), [...c.map((x) => ({ ...x, secret: x.has_secret, edit: x.id })), { ...svcCred(), secret: "none", edit: 0 }], ["name", "kind", "username", "secret", "edit"], {
    labels: { edit: "" }, cell: { kind: (v) => esc(v === "service" ? "Windows sign-in (WinRM + LDAP)" : KIND[v] || v),
      secret: (v) => (v === "none" ? `<span class="pill mute">not needed</span>` : v ? `<span class="pill good">stored</span>` : `<span class="pill warn">missing</span>`),
      edit: (id) => id === 0 ? `<a class="link" data-ctest="0">Test</a>` : `<a class="link" data-cedit="${id}">Edit</a> · <a class="link" data-ctest="${id}">Test</a> · <a class="link" data-cdel="${id}">Delete</a>` } });
  table($("#targettable"), t.map((x) => ({ ...x, credentials: x.credential_ids, edit: x.id })), ["kind", "value", "search_base", "server", "credentials", "enabled", "last_run", "last_result", "edit"], {
    labels: { edit: "", last_result: "result", search_base: "searches", enabled: "in schedule" },
    cell: { kind: (v, r) => esc(TKIND[v] || v) + (r.collect ? `<div class="muted small">${esc(r.collect.map((m) => IPM_SHORT[m] || m).join(r.kind === "ip_range" ? ", " : " and "))}</div>` : ""),
      search_base: (v, r) => r.scope_error ? `<span class="pill bad longtext">${esc(r.scope_error)}</span>` : v ? `<code class="small">${esc(v)}</code>` : r.kind === "ip_range" ? `<span class="muted">addresses</span>` : "", credentials: (ids) => esc(ids.map(credName).join(", ") || "none"),
      enabled: (v) => v ? `<span class="pill good">yes</span>` : `<span class="pill warn" title="Scan now still scans it">left out</span>`, last_run: fmtDate,
      // Full text, wrapped: errors are only useful whole. A run that worked but reached no Windows hosts is a warning.
      last_result: (v, r) => (v ? `<span class="pill longtext ${!r.last_ok ? "bad" : /(^|[;:] )0 hosts answer on WinRM/.test(v) ? "warn" : "good"}">${esc(v)}</span>` : ""),
      edit: (id) => `<a class="link" data-tscan="${id}">Scan now</a> · <a class="link" data-tedit="${id}">Edit</a> · <a class="link" data-tdel="${id}">Delete</a>` } });
  $("#credtable").querySelectorAll("[data-cedit]").forEach((a) => a.onclick = () => editCred(c.find((x) => x.id === +a.dataset.cedit)));
  $("#credtable").querySelectorAll("[data-cdel]").forEach((a) => a.onclick = async () => {
    const x = c.find((y) => y.id === +a.dataset.cdel);
    if (await confirmBox(`Delete the credential “${x.name}”? Scan targets using it will skip it.`)) { await api(`/api/credentials/${x.id}`, { method: "DELETE" }); loaders.settings(); }
  });
  $("#credtable").querySelectorAll("[data-ctest]").forEach((a) => a.onclick = async () => {
    const x = +a.dataset.ctest === 0 ? svcCred() : c.find((y) => y.id === +a.dataset.ctest);
    const host = await ask(x.kind === "windows" || x.kind === "service" ? "Test against which domain controller or PC?" : "Test against which switch or router (IP or name)?");
    if (!host) return;
    toast(`Testing ${x.name} against ${host}…`);
    try { const r = await post(`/api/credentials/${x.id}/test`, { host }); toast(r.output, !r.ok); } catch (e) { toast(e.message, true); }
  });
  $("#targettable").querySelectorAll("[data-tedit]").forEach((a) => a.onclick = () => editTarget(t.find((x) => x.id === +a.dataset.tedit)));
  $("#targettable").querySelectorAll("[data-tdel]").forEach((a) => a.onclick = async () => {
    const x = t.find((y) => y.id === +a.dataset.tdel);
    if (await confirmBox(`Stop scanning ${TKIND[x.kind]} ${x.value}? Data already collected is kept.`)) { await api(`/api/targets/${x.id}`, { method: "DELETE" }); loaders.settings(); }
  });
  $("#targettable").querySelectorAll("[data-tscan]").forEach((a) => a.onclick = async () => { await post(`/api/targets/${a.dataset.tscan}/scan`, {}); toast("Scan started."); setTimeout(pollStatus, 500); });
  loadJobs(t);
  $("#dwform").dameware_mode.value = s.dameware_mode;
  api("/api/dameware/kit").then((k) => {
    $("#dwsfx").textContent = k.suffixes.length ? `The zip lets full names in ${k.suffixes.map((x) => "." + x).join(", ")} through as well as short names and private IPs.`
      : "No DNS domain is known yet, so the launcher accepts short names (like WS-031) and private IPs only.";
  }).catch(() => {});
};
const kick = () => document.querySelector(".modal [name=kind]")?.dispatchEvent(new Event("change", { bubbles: true }));
async function editCred(x = {}) {
  const pending = formModal(`<h3>${x.id ? "Edit" : "Add"} credential</h3>
    <label>Name<input name="name" required value="${esc(x.name || "")}" placeholder="for example CORP scan account"></label>
    <label>Type<select name="kind">${Object.entries(KIND).map(([k, l]) => `<option value="${k}" ${x.kind === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <label class="cu">Username<input name="username" value="${esc(x.username || "")}" placeholder="CORP\\svc-netinv"></label>
    <label class="cs">Password<input name="secret" type="password" autocomplete="new-password" placeholder="${x.has_secret ? "leave blank to keep the stored one" : ""}"></label>
    <label class="cs2">Privacy key (AES)<input name="secret2" type="password" autocomplete="new-password" placeholder="${x.has_secret2 ? "leave blank to keep the stored one" : ""}"></label>
    <p class="hint">Stored encrypted on the server. It is never sent back to the browser.</p>`, true);
  kick();
  const f = await pending;
  if (!f) return;
  try { await post(`/api/credentials${x.id ? `?cid=${x.id}` : ""}`, f); toast("Credential saved."); loaders.settings(); } catch (e) { toast(e.message, true); }
}
// relabel credential fields to match the type while the modal is open
document.addEventListener("change", (e) => {
  if (e.target.name !== "kind" || !e.target.closest(".modal")) return;
  const m = e.target.closest(".modal"), k = e.target.value;
  if (!m.querySelector(".cu")) return;
  m.querySelector(".cu").firstChild.textContent = k === "snmp2" ? "(not used)" : k === "snmp3" ? "SNMPv3 user" : "Username";
  m.querySelector(".cs").firstChild.textContent = k === "snmp2" ? "Community" : k === "snmp3" ? "Auth key (SHA)" : "Password";
  m.querySelector(".cs2").hidden = k !== "snmp3";
});
async function editTarget(x = {}) {
  const kind = x.kind || "ad_domain";
  const pending = formModal(`<h3>${x.id ? "Edit" : "Add"} scan target</h3>
    <label>Scan<select name="kind" id="tkind">${Object.entries(TKIND).map(([k, l]) => `<option value="${k}" ${kind === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <label>Value<input name="value" required value="${esc(x.value || "")}" id="tvalue" placeholder="${esc(THELP[kind][0])}"></label>
    <p class="hint" id="thelp">${esc(THELP[kind][1])}</p>
    <div id="tcollect" class="checks" ${kind === "ad_domain" ? "" : "hidden"}><span class="muted">Read from the domain:</span>
      <label><input type="checkbox" data-multi="1" name="collect" value="computers" ${!x.collect || x.collect.includes("computers") ? "checked" : ""}> Computers (and scan them over WinRM)</label>
      <label><input type="checkbox" data-multi="1" name="collect" value="users" ${!x.collect || x.collect.includes("users") ? "checked" : ""}> User accounts and groups</label></div>
    <div id="tmethods" class="checks" ${kind === "ip_range" ? "" : "hidden"}><span class="muted">On these addresses, run:</span>
      ${Object.entries(IPM).map(([k, l]) => `<label><input type="checkbox" data-multi="1" name="methods" value="${k}" ${!x.collect || x.kind !== "ip_range" || x.collect.includes(k) ? "checked" : ""}> ${l}</label>`).join("")}</div>
    <label id="tserver">Domain controller (optional)<input name="server" value="${esc(x.server || "")}" placeholder="dc01.corp.example.com, blank = find one"></label>
    <label>Credentials to try, in order</label>
    <div class="checks">${[...creds, svcCred()].map((c) => `<label><input type="checkbox" data-multi="1" name="credential_ids" value="${c.id}" ${(x.credential_ids || []).includes(c.id) ? "checked" : ""}> ${esc(c.name)} <span class="muted">${esc(c.kind === "service" ? `Windows sign-in as ${c.username}, no password` : KIND[c.kind])}</span></label>`).join("")}</div>
    <label class="chk"><input type="checkbox" name="enabled" ${x.enabled === false ? "" : "checked"}> Include in scheduled scans</label>
    <p class="hint">Untick to leave this target out of scheduled scans; Scan now still scans it. To pause a scan, untick Enabled on its job in Settings, Scan schedule.</p>`, true);
  kick();
  const f = await pending;
  if (!f) return;
  f.credential_ids = (f.credential_ids || []).map(Number);
  if (f.kind === "ip_range") f.collect = f.methods;
  else if (f.kind !== "ad_domain") delete f.collect;
  delete f.methods;
  try { await post(`/api/targets${x.id ? `?tid=${x.id}` : ""}`, f); toast("Scan target saved."); loaders.settings(); } catch (e) { toast(errText(e), true); }
}
document.addEventListener("change", (e) => {
  if (e.target.id !== "tkind") return;
  const k = e.target.value;
  $("#tvalue").placeholder = THELP[k][0]; $("#thelp").textContent = THELP[k][1]; $("#tserver").hidden = k === "ip_range"; $("#tcollect").hidden = k !== "ad_domain"; $("#tmethods").hidden = k !== "ip_range";
});
const errText = (e) => { try { return JSON.parse(e.message).detail || e.message; } catch { return e.message; } };
$("#addcred").onclick = () => editCred();
$("#addtarget").onclick = () => editTarget();
$("#scanall").onclick = async () => { await post("/api/scan/all", {}); toast("Full scan started."); setTimeout(pollStatus, 500); };
// ------------------------------------------------------------ scan schedule (jobs)
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
let jobData = { jobs: [], collectors: {} }, jobTargets = [];
async function loadJobs(targets) {
  if (targets) jobTargets = targets;
  jobData = await api("/api/jobs");
  $("#jobcap").max_concurrent.value = jobData.max_concurrent;
  $("#jobcap").reach_interval.value = jobData.reach_interval;
  const stateCell = (v, r) => r.state ? `<span class="pill warn">${r.state}</span>` : !r.enabled ? `<span class="pill mute">off</span>` : fmtDate(r.next_run);
  table($("#jobtable"), jobData.jobs.map((j) => ({ ...j, what: j.collectors.map((c) => JOB_LABEL[c] || c).join(", "), next: j.id, act: j.id })),
    ["name", "scope", "what", "sign_in", "schedule", "next", "last_run", "last_result", "act"], {
      labels: { what: "scans", sign_in: "signs in as", next: "next run", last_result: "result", act: "" },
      cell: { next: stateCell, sign_in: (v) => `<span class="small">${esc(v || "scanning credentials")}</span>`, last_run: (v, r) => v ? `${fmtDate(v)}${r.last_seconds != null ? ` <span class="muted small">(${Math.round(r.last_seconds / 60)} min)</span>` : ""}` : "never",
        last_result: (v, r) => v ? `<span class="pill longtext ${r.last_ok ? "good" : "bad"}" title="${esc(r.ran_by ? `Ran on NetInventory ${r.ran_by}` : "Written by an older NetInventory version")}">${esc(v)}</span>` : "",
        act: (id) => `<a class="link" data-jrun="${id}">Run now</a> · <a class="link" data-jhist="${id}">History</a> · <a class="link" data-jedit="${id}">Edit</a> · <a class="link" data-jdel="${id}">Delete</a>` } });
  const byId = (a, k) => jobData.jobs.find((j) => j.id === +a.dataset[k]);
  $("#jobtable").querySelectorAll("[data-jrun]").forEach((a) => a.onclick = async () => {
    const j = byId(a, "jrun"), ra = await getRunAs();
    const f = await formModal(`<h3>Run ${esc(j.name)} now</h3>${signInField(ra, { label: "Sign in with (this run only)", selected: j.credential_id ?? "",
      note: "Used for Active Directory, PC inventory and DC logons. Scanning credentials = each target's ticked accounts, as the schedule does. SNMP keeps its own community strings." })}`);
    if (!f) return;
    try { const r = await post(`/api/jobs/${j.id}/run`, { job_account: false, credential_id: credVal(f.credential_id) }); toast(r.output); setTimeout(() => { loadJobs(); pollStatus(); }, 1000); } catch (e) { toast(errText(e), true); }
  });
  $("#jobtable").querySelectorAll("[data-jedit]").forEach((a) => a.onclick = () => editJob(byId(a, "jedit")));
  $("#jobtable").querySelectorAll("[data-jdel]").forEach((a) => a.onclick = async () => {
    const j = byId(a, "jdel");
    if (await confirmBox(`Delete the scan job "${j.name}"? Data already collected is kept.`)) { await api(`/api/jobs/${j.id}`, { method: "DELETE" }); loadJobs(); }
  });
  $("#jobtable").querySelectorAll("[data-jhist]").forEach((a) => a.onclick = async () => {
    const j = byId(a, "jhist"), h = await api(`/api/jobs/${j.id}/history`);
    drawer(`<h2>${esc(j.name)}</h2><p class="muted">${esc(j.schedule)} · ${esc(j.scope)}</p><div id="jobhist"></div>`);
    table($("#jobhist"), h, ["started", "seconds", "ok", "result"], { labels: { seconds: "took (s)" },
      cell: { ok: (v, r) => { const sk = v === false && /^Skipped/.test(r.result || ""); return `<span class="pill ${sk ? "warn" : v ? "good" : v === false ? "bad" : "mute"}">${sk ? "skipped" : v ? "ok" : v === false ? "failed" : "running"}</span>`; },
        result: (v) => `<span class="longtext">${esc(v || "")}</span>` } });
  });
}
async function editJob(j = null) {
  const ra = await getRunAs();
  const v = j || { name: "", enabled: true, target_ids: [], collectors: ["ad", "pcs"], every_min: 30, at_time: null, days: "0123456", window_start: null, window_end: null, max_parallel: null };
  const mode = v.at_time ? "daily" : v.every_min ? "every" : "manual";
  const f = await formModal(`<h3>${j ? "Edit" : "New"} scan job</h3>
    <label>Name <input name="name" value="${esc(v.name)}" placeholder="Front office PCs, every 30 minutes" required></label>
    <fieldset><legend>Scan these targets <span class="muted small">(none ticked = all targets)</span></legend>
      ${jobTargets.length ? jobTargets.map((t) => `<label class="check"><input type="checkbox" data-multi="1" name="t" value="${t.id}" ${v.target_ids.includes(t.id) ? "checked" : ""}> ${esc(TKIND[t.kind] || t.kind)}: ${esc(t.value)}</label>`).join("")
        : `<p class="muted small">No scan targets yet: add them under "What to scan".</p>`}
      <p class="muted small">To scan one OU on its own schedule, add it under "What to scan" as an OU of computers, then pick it here.</p></fieldset>
    <fieldset><legend>Collect</legend>
      ${Object.entries(jobData.collectors).map(([k, l]) => `<label class="check"><input type="checkbox" data-multi="1" name="c" value="${k}" ${v.collectors.includes(k) ? "checked" : ""}> ${esc(l)}</label>`).join("")}</fieldset>
    <fieldset><legend>On IP ranges, run <span class="muted small">(none ticked = what each range has ticked)</span></legend>
      ${Object.entries(IPM_SHORT).map(([k, l]) => `<label class="check"><input type="checkbox" data-multi="1" name="ipm" value="${k}" ${(v.ip_methods || []).includes(k) ? "checked" : ""}> ${l}</label>`).join("")}
      <p class="muted small">Applies when this job scans IP ranges. A method also needs to be ticked on the range itself.</p></fieldset>
    <fieldset><legend>When</legend>
      <label>Run <select name="mode"><option value="every" ${mode === "every" ? "selected" : ""}>repeatedly</option><option value="daily" ${mode === "daily" ? "selected" : ""}>once a day</option><option value="manual" ${mode === "manual" ? "selected" : ""}>only when started by hand</option></select></label>
      <label class="m-every">Every <input name="every_n" type="number" min="1" value="${v.every_min ? (v.every_min % 60 === 0 ? v.every_min / 60 : v.every_min) : 30}" style="width:5em">
        <select name="every_u"><option value="1" ${v.every_min && v.every_min % 60 ? "selected" : ""}>minutes</option><option value="60" ${v.every_min && v.every_min % 60 === 0 ? "selected" : ""}>hours</option></select></label>
      <label class="m-daily">At <input name="at_time" type="time" value="${esc(v.at_time || "02:00")}"></label>
      <div class="days">${DAYS.map((d, i) => `<label class="check"><input type="checkbox" data-multi="1" name="d" value="${i}" ${v.days.includes(String(i)) ? "checked" : ""}> ${d}</label>`).join("")}</div>
      <label class="m-every">Only between <input name="window_start" type="number" min="0" max="23" placeholder="any" value="${v.window_start ?? ""}" style="width:4em">:00 and
        <input name="window_end" type="number" min="0" max="23" placeholder="any" value="${v.window_end ?? ""}" style="width:4em">:00 <span class="muted small">(server time; 18 and 6 means overnight)</span></label></fieldset>
    <label>Only PCs in this group <select name="group_name"><option value="">(any: what the targets above cover)</option>
      ${(jobData.groups || []).map((g) => `<option ${g === v.group_name ? "selected" : ""}>${esc(g)}</option>`).join("")}</select>
      <span class="muted small">Limits PC inventory and Windows update scans to the group's computers.</span></label>
    ${signInField(ra, { selected: v.credential_id ?? "", note: "Scanning credentials = each target's ticked accounts. Pick one account to scan with only that one. Run now lets you change it for one run." })}
    <label>PCs scanned at once over WinRM <input name="max_parallel" type="number" min="1" max="64" placeholder="16" value="${v.max_parallel ?? ""}" style="width:5em"></label>
    <label class="check"><input type="checkbox" name="enabled" ${v.enabled ? "checked" : ""}> Enabled</label>`, true, (form) => {
      const sync = () => { const m = form.mode.value; form.querySelectorAll(".m-every").forEach((e) => e.hidden = m !== "every"); form.querySelectorAll(".m-daily").forEach((e) => e.hidden = m !== "daily"); };
      form.mode.onchange = sync; sync();
    });
  if (!f) return;
  const num = (x) => (x === "" || x == null ? null : +x);
  const body = { name: f.name, enabled: f.enabled, target_ids: f.t.map(Number), collectors: f.c, days: f.d.join(""),
    every_min: f.mode === "every" ? (+f.every_n) * (+f.every_u) : null, at_time: f.mode === "daily" ? f.at_time : null,
    window_start: f.mode === "every" ? num(f.window_start) : null, window_end: f.mode === "every" ? num(f.window_end) : null, max_parallel: num(f.max_parallel), ip_methods: f.ipm, group_name: f.group_name || null, credential_id: credVal(f.credential_id) };
  try { await post(`/api/jobs${j ? `?jid=${j.id}` : ""}`, body); toast("Scan job saved."); loadJobs(); }
  catch (e) { toast(errText(e), true); }
}
$("#addjob").onclick = () => editJob();
$("#jobcap").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/jobs/settings", { method: "PUT", body: JSON.stringify({ max_concurrent: +e.target.max_concurrent.value, reach_interval: +e.target.reach_interval.value }) }); toast("Saved."); }
  catch (er) { toast(errText(er), true); }
};
$("#dwform").onsubmit = async (e) => {
  e.preventDefault();
  appSettings = await api("/api/settings", { method: "PUT", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
  toast("DameWare setting saved.");
};

// ------------------------------------------------------------ software updates
async function loadUpdate(force = false) {
  let u;
  try { u = force ? await post("/api/update/check", {}) : await api("/api/update"); } catch { return; }
  $("#updbadge").hidden = !u.available;
  $("#updbadge").title = u.available ? `Version ${u.latest} is available (you have ${u.current})` : "";
  const when = u.checked ? `Last checked ${fmtDate(u.checked)}.` : "Not checked yet.";
  const ins = u.instances || { running: [], old_process_results: [] };
  const others = ins.running.filter((r) => !r.this);
  const procs = ins.running.map((r) => `<div>${esc(r.version)} on ${esc(r.host)}, pid ${r.pid}${r.this ? ` <span class="muted">(this page)</span>` : ""}
      <span class="muted small">since ${fmtDate(r.started)} · ${esc(r.path || "")}</span></div>`).join("");
  const warn = (others.length ? `<p class="pill bad longtext">${others.length + 1} NetInventory server processes are running against this database. Each one runs the scan schedule, so results can come from the other one. Stop the extra one (see the list above), or reinstall to stop leftover processes on this server.</p>` : "")
    + (ins.old_process_results.length ? `<p class="pill bad longtext">A NetInventory process from an older version is still running against this database: it wrote the last result of ${esc(ins.old_process_results.join(", "))} after this version started. Reinstall (repair) on this server stops leftover processes; if it keeps happening, another server is using this database.</p>` : "");
  $("#updinfo").innerHTML = `<div class="kvr"><span>This version</span><div><b>${esc(u.current)}</b></div></div>
    <div class="kvr"><span>Running</span><div>${procs}</div></div>${warn}
    ${u.latest ? `<div class="kvr"><span>Newest</span><div>${esc(u.latest)} ${u.published ? `<span class="muted">published ${fmtDate(u.published)}</span>` : ""}
      ${u.available ? `<span class="pill warn">update available</span>` : `<span class="pill good">up to date</span>`}</div></div>` : ""}
    ${u.available && u.notes ? `<div class="kvr"><span>What's new</span><div class="longtext">${esc(u.notes)}</div></div>` : ""}
    <p class="muted">${when} ${u.error ? `<span class="pill bad longtext">${esc(u.error)}</span>` : ""}</p>
    ${u.message ? `<p class="pill warn longtext">${esc(u.message)}</p>` : ""}
    ${u.available && !u.can_install ? `<p class="muted">Install updates with the installer on the Windows server. For Docker, pull the new image.</p>` : ""}`;
  $("#updinstall").hidden = !(u.available && u.can_install) || u.installing;
  $("#updinstall").textContent = `Install ${u.latest || "update"} now`;
  $("#updreinstall").hidden = !u.can_install || u.installing;
  if (force) toast(u.error ? `Check failed: ${u.error}` : u.available ? `Version ${u.latest} is available.` : `Up to date (${u.current}).`, !!u.error);
}
$("#updcheck").onclick = async () => { $("#updcheck").disabled = true; $("#updcheck").textContent = "Checking…"; await loadUpdate(true); $("#updcheck").disabled = false; $("#updcheck").textContent = "Check for updates now"; };
// After an install starts: show progress, ride out the restart, and say when the new version answers.
async function watchUpdate(from) {
  const started = Date.now();
  let down = false;
  const tick = async () => {
    try {
      const u = await api("/api/update");
      if (down || (from && u.current !== from)) { toast(`NetInventory ${u.current} is running.`); loadUpdate(); return; }
      $("#updinfo").querySelector(".updprog")?.remove();
      $("#updinfo").insertAdjacentHTML("beforeend", `<p class="pill warn longtext updprog">${esc(u.message || "Waiting for setup to start…")}</p>`);
    } catch {
      down = true;
      $("#updinfo").querySelector(".updprog")?.remove();
      $("#updinfo").insertAdjacentHTML("beforeend", `<p class="pill warn longtext updprog">Setup is running; NetInventory is restarting…</p>`);
    }
    if (Date.now() - started < 15 * 60000) setTimeout(tick, 5000);
    else toast("The update is taking longer than expected. Check the update log in the data folder's logs.", true);
  };
  setTimeout(tick, 3000);
}
$("#updbadge").onclick = () => showTab("settings");
async function startInstall(force) {
  const q = force
    ? "Reinstall the newest published version now? Use this to repair a broken install. NetInventory stops for a minute or two; running scans are interrupted. Your data, settings and credentials are kept."
    : "Install the update now? NetInventory stops for a minute or two while it upgrades. Running scans are interrupted. Your data, settings and credentials are kept.";
  if (!(await confirmBox(q))) return;
  const from = (await api("/api/update")).current;
  try { const r = await post("/api/update/install", { force }); toast(r.output); watchUpdate(force ? null : from); }
  catch (e) { toast(errText(e), true); }
  loadUpdate();
}
$("#updinstall").onclick = () => startInstall(false);
$("#updreinstall").onclick = () => startInstall(true);

// ------------------------------------------------------------ signed-in user, sign-in settings
// Who is signed in. Settings is only for admins (Settings > Sign-in > Admins); the server enforces it too.
let me = null;
function applyMe(m) {
  me = m; $("#whoami").textContent = m.user;
  $("#whoami").title = m.admin ? "NetInventory admin" : "Signed in (not an admin: no Settings)";
  const b = document.querySelector('#tabs button[data-tab="settings"]');
  if (b) b.hidden = !m.admin;
  document.body.classList.toggle("notadmin", !m.admin);
  if (!m.admin && $("#settings").classList.contains("active")) showTab("overview");
}
// If this browser is now signed in as someone else (another tab signed in), or signed out, start over: nothing on
// this page belongs to the new person.
async function checkSameUser() {
  if (!me) return;
  try {
    const r = await fetch("/api/me", { cache: "no-store" });
    if (r.status === 401) { clearLocalState(); location.replace("/login"); return; }
    const m = await r.json();
    if (m.user !== me.user) { clearLocalState(); location.replace("/"); return; }
    if (m.admin !== me.admin) applyMe(m);
  } catch {}
}
// Your own settings (anyone, admin or not): click your name.
$("#whoami").style.cursor = "pointer";
$("#whoami").onclick = async () => {
  const s = await api("/api/settings");
  const f = await formModal(`<h3>Your settings</h3><p class="muted small">Only for you (${esc(me?.user || "")}); nobody else is affected.</p>
    <label>DameWare signs in with <select name="dameware_mode"><option value="windows" ${s.dameware_mode !== "saved" ? "selected" : ""}>my Windows logon (default)</option>
      <option value="saved" ${s.dameware_mode === "saved" ? "selected" : ""}>the saved host entry in DameWare</option></select></label>`);
  if (!f) return;
  try { appSettings = await api("/api/settings", { method: "PUT", body: JSON.stringify({ dameware_mode: f.dameware_mode }) }); toast("Saved for you."); }
  catch (e) { toast(errText(e), true); }
};
document.addEventListener("visibilitychange", () => { if (!document.hidden) checkSameUser(); });
window.addEventListener("focus", checkSameUser);
// Back after signing out must not show the last person's page from the browser's back/forward cache.
window.addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
// The browser's own autofill history would offer one person's searches and filters to the next: keep it off for
// everything but the sign-in form.
document.addEventListener("focusin", (e) => {
  const t = e.target;
  if (t.matches?.("input:not([type=password]):not([type=checkbox]):not([type=radio]), textarea") && !t.hasAttribute("autocomplete")) t.setAttribute("autocomplete", "off");
}, true);
// Nothing one person chose in this browser (open tab, filters...) carries over to the next person who signs in.
function clearLocalState() { try { sessionStorage.clear(); localStorage.clear(); } catch {} }
$("#logout").onclick = async () => { clearLocalState(); await fetch("/api/logout", { method: "POST" }); location.replace("/login"); };
// ------------------------------------------------------------ HTTPS certificate
// ------------------------------------------------------------ NetInventory Agent: enrollment, approvals, revoke
async function loadAgents(newToken = null) {
  const d = await api("/api/agents");
  const cmd = (tok) => `msiexec /i NetInventory-Agent.msi /qn SERVER=${d.server} TOKEN=${tok}${d.pin ? ` PIN=${d.pin}` : ""}`;
  $("#agentinfo").innerHTML = `
    ${!d.https ? `<p class="pill bad longtext">This server isn't on HTTPS. Agents only talk HTTPS: set up the certificate below first.</p>` : ""}
    <div class="kvr"><span>Push</span><div>Select PCs in Devices and click <b>Push agent</b>: installs it over WinRM, no download needed.</div></div>
    <div class="kvr"><span>Download</span><div><a class="link" href="${esc(d.msi_url)}" download="NetInventory-Agent.msi">NetInventory-Agent.msi</a> <span class="muted small">(for GPO software installation, Intune or a script${d.msi_local ? `; served by this server, and also on it in <code>${esc(d.msi_folder)}</code>` : ""})</span></div></div>
    <div class="kvr"><span>Server</span><div><code>${esc(d.server)}</code></div></div>
    <div class="kvr"><span>Certificate pin</span><div>${d.pin ? `<code class="small">${esc(d.pin)}</code> <span class="muted small">SHA-256 of this server's certificate. Agents refuse any other server. After changing the certificate, update the pin (GPO) and reinstall or re-enroll.</span>` : `<span class="muted">none (no certificate)</span>`}</div></div>
    <div class="kvr"><span>Enrollment token</span><div>${newToken ? `<code>${esc(newToken)}</code> <span class="pill warn">shown once: copy it now</span>`
      : d.token.set ? `set ${esc(fmtDate(d.token.created))}, ends in <code>…${esc(d.token.hint)}</code>` : `<span class="muted">none: agents can't enroll</span>`}
      <button class="ghost small" id="agtok">${d.token.set ? "New token" : "Create token"}</button>${d.token.set ? ` <button class="ghost small" id="agtokoff">Turn off enrollment</button>` : ""}
      <div class="muted small">Only used once per PC, to get that PC's own secret. A new token doesn't affect enrolled PCs.</div></div></div>
    ${newToken ? `<div class="kvr"><span>Install command</span><div><code class="small">${esc(cmd(newToken))}</code></div></div>` : ""}
    <form id="agset" class="inline row"><label>New PCs <select name="approve">
        <option value="ad" ${d.approve === "ad" ? "selected" : ""}>are approved if they're in Active Directory</option>
        <option value="all" ${d.approve === "all" ? "selected" : ""}>are always approved</option>
        <option value="manual" ${d.approve === "manual" ? "selected" : ""}>wait for my approval</option></select></label>
      <label>Inventory every <input name="inventory_hours" type="number" min="1" max="336" value="${d.inventory_hours}" style="width:4.5em"> hours</label><button class="ghost">Save</button></form>
    <p class="muted small">GPO without command line: deploy the MSI, then set <code>Server</code>, <code>EnrollToken</code> and <code>Pin</code> (strings) in
      <code>HKLM\\SOFTWARE\\Policies\\NetInventory\\Agent</code> with Group Policy Preferences > Registry. A PC that's already enrolled, or a revoked one, always waits for approval.</p>`;
  $("#agtok").onclick = async () => {
    if (d.token.set && !(await confirmBox("Make a new enrollment token? The old one stops working for new PCs (enrolled PCs are not affected); update it in your GPO or install command."))) return;
    const r = await post("/api/agents/token", {}); loadAgents(r.token);
  };
  if ($("#agtokoff")) $("#agtokoff").onclick = async () => { if (await confirmBox("Turn off enrollment? New PCs can't enroll until you create a token. Enrolled PCs keep reporting.")) { await api("/api/agents/token", { method: "DELETE" }); loadAgents(); } };
  $("#agset").onsubmit = async (e) => { e.preventDefault(); try { await api("/api/agents/settings", { method: "PUT", body: JSON.stringify({ approve: e.target.approve.value, inventory_hours: +e.target.inventory_hours.value }) }); toast("Saved."); } catch (er) { toast(errText(er), true); } };
  const AST = { active: "good", pending: "warn", revoked: "bad" };
  table($("#agenttable"), d.agents.map((a) => ({ ...a, act: a.id })), ["hostname", "status", "last_seen", "last_inventory", "version", "run_as", "last_ip", "enrolled", "act"], {
    labels: { last_seen: "heartbeat", last_inventory: "inventory", run_as: "runs as", last_ip: "from", act: "" },
    cell: { hostname: hostLink, status: (v, r) => `<span class="pill ${AST[v] || "mute"}">${esc(v)}</span>${r.note ? `<div class="muted small">${esc(r.note)}</div>` : ""}`,
      last_seen: (v) => v ? `${esc(fmtDate(v))}` : "", last_inventory: (v, r) => `${esc(fmtDate(v) || "not yet")}${r.inventory_requested ? ` <span class="muted small">(due)</span>` : ""}`,
      act: (id, r) => [r.status === "pending" ? `<a class="link" data-ag="approve" data-id="${id}">Approve</a>` : "",
        r.status === "active" ? `<a class="link" data-ag="inventory" data-id="${id}">Inventory now</a>` : "",
        r.status !== "revoked" ? `<a class="link" data-ag="revoke" data-id="${id}">Revoke</a>` : `<a class="link" data-ag="delete" data-id="${id}">Remove</a>`].filter(Boolean).join(" · ") } });
  if (!d.agents.length) $("#agenttable").innerHTML = `<p class="muted">No agents enrolled yet.</p>`;
  $("#agenttable").querySelectorAll("[data-ag]").forEach((a) => a.onclick = async () => {
    if (a.dataset.ag === "revoke" && !(await confirmBox("Revoke this agent? It can't report any more; if it tries to enroll again it waits for your approval."))) return;
    try { toast((await post(`/api/agents/${a.dataset.id}/${a.dataset.ag}`, {})).output); } catch (e) { toast(errText(e), true); }
    loadAgents();
  });
}

async function loadTls() {
  const t = await api("/api/tls");
  if (!t.https) { $("#tlsinfo").textContent = "HTTPS is off (no certificate in config.toml)."; return; }
  $("#tlsinfo").innerHTML = `${t.self_signed ? `<span class="pill warn">self-signed</span> Browsers warn until PCs trust it (see below).` : `<span class="pill good">issued by ${esc(t.issuer)}</span>`}
    <br>${esc(t.subject)} · valid until ${fmtDate(t.not_after)} · names: ${esc(t.names.join(", "))}
    ${t.pending_request ? `<br><span class="pill mute">a certificate request is waiting for its certificate</span>` : ""}`;
}
$("#tlscsr").onclick = async () => {
  try {
    const r = await fetch("/api/tls/csr", { method: "POST", credentials: "same-origin" });
    if (!r.ok) throw new Error(await r.text());
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(await r.blob()), download: "NetInventory.req" });
    a.click(); toast("Request downloaded. Submit it to your CA, then install the certificate it returns."); loadTls();
  } catch (e) { toast(errText(e), true); }
};
const TLS_HINT = {
  auto: "Pick the file(s) and NetInventory works out the format: a .pfx, a PEM or DER certificate (with a key file, a key inside it, or the request made here), or a .p7b chain.",
  pfx: "One file with the certificate, its private key and usually the CA chain. Export it from Windows with \"Yes, export the private key\", or download it from your CA.",
  request: "The .cer / .crt / .pem (PEM or DER) or .p7b your CA returned for \"Create request for AD CS\". The private key is already on this server.",
  pem_key: "A certificate (.crt, .cer or .pem, PEM or DER) and its private key (.key: PKCS#8, RSA or EC, encrypted or not), e.g. from openssl, Let's Encrypt or a Linux CA.",
  pem_combined: "A single .pem holding the certificate, its private key and optionally the chain.",
  store: "A certificate with a private key in Local Computer > Personal on this server (certlm.msc). Its key must be exportable.",
};
function tlsFormat() {
  const f = $("#tlsfmt").value;
  $("#tlsfmthint").textContent = TLS_HINT[f] || "";
  document.querySelectorAll("#tlsform .tlsrow").forEach(r => { r.hidden = !r.dataset.for.split(" ").includes(f); });
  $("#tlscertlabel").textContent = f === "pfx" ? ".pfx / .p12 file" : f === "pem_combined" ? "PEM file" : "Certificate file";
  $("#tlspreview").innerHTML = "";
  if (f === "store") loadTlsStore();
}
async function loadTlsStore() {
  const sel = $("#tlsstore");
  try {
    const d = await api("/api/tls/store");
    sel.innerHTML = d.certs.length ? `<option value="">Choose a certificate…</option>` + d.certs.map(c =>
      `<option value="${esc(c.thumbprint)}"${c.expired ? " disabled" : ""}>${esc((c.names[0] || c.subject).slice(0, 60))} · ${esc(c.issuer.replace(/^CN=/, "").split(",")[0])} · until ${fmtDate(c.not_after)}${c.expired ? " (expired)" : !c.server_auth ? " (not for web servers)" : ""}${c.friendly ? " · " + esc(c.friendly) : ""}</option>`).join("")
      : `<option value="">No certificates with a private key in Local Computer > Personal</option>`;
  } catch (e) { sel.innerHTML = `<option value="">${esc(errText(e))}</option>`; }
}
async function readB64(input) {
  const f = input && input.files && input.files[0];
  if (!f) return null;
  const buf = new Uint8Array(await f.arrayBuffer());
  let bin = ""; for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(bin);
}
async function tlsBody(form) {
  const fmt = form.format.value;
  const b = { format: fmt, password: form.password.value || null, key_password: form.key_password.value || null };
  if (fmt === "store") {
    if (!form.thumbprint.value) throw new Error("Choose a certificate from the store.");
    b.thumbprint = form.thumbprint.value;
    return b;
  }
  b.data = await readB64(form.file);
  if (!b.data) throw new Error("Choose the certificate file.");
  if (fmt === "auto" || fmt === "pem_key") b.key = await readB64(form.key);
  if (fmt === "pem_key" && !b.key) throw new Error("Choose the private key file.");
  if (fmt !== "pfx") b.chain = await readB64(form.chain);
  return b;
}
function tlsPreview(s) {
  const kv = (k, v) => `<div class="kvr"><span>${k}</span><div>${v}</div></div>`;
  $("#tlspreview").innerHTML = `<p><span class="pill good">certificate and key match</span> ${esc(s.format)}, key ${esc(s.key_source)} (${esc(s.key_type)})</p>
    ${kv("Subject", esc(s.subject))}${kv("Issuer", s.self_signed ? "self-signed" : esc(s.issuer))}
    ${kv("Valid", `${fmtDate(s.not_before)} to ${fmtDate(s.not_after)}`)}${kv("Names", esc(s.names.join(", ") || "none"))}
    ${kv("Chain", s.chain.length ? s.chain.map(esc).join("<br>") : `<span class="muted">none included</span>`)}
    ${kv("SHA-256", `<code class="small">${esc(s.sha256)}</code>`)}
    ${s.warnings.map(w => `<p class="pill warn longtext">${esc(w)}</p>`).join("")}`;
}
$("#tlsfmt").onchange = tlsFormat;
$("#tlscheck").onclick = async () => {
  try { tlsPreview(await post("/api/tls/check", await tlsBody($("#tlsform")))); }
  catch (er) { $("#tlspreview").innerHTML = `<p class="pill bad longtext">${esc(errText(er))}</p>`; }
};
$("#tlsform").onsubmit = async (e) => {
  e.preventDefault();
  try {
    const body = await tlsBody(e.target);
    tlsPreview(await post("/api/tls/check", body));
    const r = await post("/api/tls/import", body);
    toast(r.output); e.target.reset(); tlsFormat(); setTimeout(loadTls, 30000);
  } catch (er) { toast(errText(er), true); }
};
api("/api/tls/formats").then(d => { $("#tlsfmtstore").hidden = !d.store; }).catch(() => {});
tlsFormat();

// ------------------------------------------------------------ scanning exclusions
const EXCL_HINT = { event: "Microsoft-Windows-DistributedCOM 10009", ip: "10.0.5.0/24, 10.0.5.10-10.0.5.50 or 10.0.5.7",
  host: "KIOSK-* or lab-pc01.corp.example.com", ou: "OU=Lab,DC=corp,DC=example,DC=com", mac: "00:15:5D:01:02:03 or 00:15:5D*" };
let exclRows = [], exclKinds = {};
async function loadExclusions() {
  const d = await api("/api/exclusions");
  exclRows = d.rows; exclKinds = d.kinds;
  const opts = Object.entries(exclKinds).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("");
  if (!$("#exclkind").options.length) {
    $("#exclkind").innerHTML = opts;
    $("#exclfiltkind").innerHTML += opts;
    $("#exclvalue").placeholder = EXCL_HINT[$("#exclkind").value];
  }
  drawExclusions();
}
function drawExclusions() {
  const k = $("#exclfiltkind").value;
  table($("#excltable"), exclRows.filter((r) => !k || r.kind === k).map((r) => ({ ...r, type: exclKinds[r.kind] || r.kind, del: r.id })),
    ["type", "value", "note", "created_by", "created", "del"], {
      filterEl: $("#exclfilter"), labels: { value: "exclude", created_by: "added by", created: "added", del: "" },
      cell: { del: (id) => `<a class="link small" data-xdel="${id}">delete</a>` } });
  $("#excltable").querySelectorAll("[data-xdel]").forEach((a) => a.onclick = async () => {
    if (!(await confirmBox("Delete this exclusion? Matching items are scanned again from the next scan."))) return;
    try { await api(`/api/exclusions/${a.dataset.xdel}`, { method: "DELETE" }); loadExclusions(); } catch (e) { toast(errText(e), true); }
  });
}
$("#exclkind").onchange = () => { $("#exclvalue").placeholder = EXCL_HINT[$("#exclkind").value]; };
$("#exclfiltkind").onchange = drawExclusions;
$("#exclfilter").oninput = drawExclusions;
$("#exclform").onsubmit = async (e) => {
  e.preventDefault();
  try { await post("/api/exclusions", Object.fromEntries(new FormData(e.target))); e.target.value.value = ""; e.target.note.value = ""; toast("Exclusion added. It applies from the next scan."); loadExclusions(); }
  catch (er) { toast(errText(er), true); }
};

async function loadAuth() {
  const a = await api("/api/auth");
  const f = $("#authform");
  f.ad_domain.value = a.ad_domain || ""; f.ad_group.value = a.ad_group || ""; f.ad_server.value = a.ad_server || "";
  f.access_group.innerHTML = `<option value="">(none)</option>` + (a.user_groups || []).map((g) => `<option ${g === a.access_group ? "selected" : ""}>${esc(g)}</option>`).join("");
  f.admin_users.value = a.admin_users || ""; f.admin_group.value = a.admin_group || "";
  f.admin_user_group.innerHTML = `<option value="">(none)</option>` + (a.user_groups || []).map((g) => `<option ${g === a.admin_user_group ? "selected" : ""}>${esc(g)}</option>`).join("");
  $("#authstate").innerHTML = `${kvRow("Local admin", a.local_user ? (a.local_enabled ? `<span class="pill warn">on</span> ${esc(a.local_user)}`
      : `<span class="pill good">off</span> turned back on by deleting <code>${esc(a.local_disabled_file)}</code>`) : "not configured")}
    ${kvRow("AD sign-in", a.ad_group || a.access_group ? `<span class="pill good">on</span> ${[a.ad_group && `members of ${esc(a.ad_group)}`, a.access_group && `the user group ${esc(a.access_group)}`].filter(Boolean).join(" or ")} in ${esc(a.ad_domain)}` : `<span class="pill mute">off</span>`)}
    ${kvRow("Admins", a.admins_set ? [a.admin_users && esc(a.admin_users), a.admin_group && `members of ${esc(a.admin_group)}`, a.admin_user_group && `the user group ${esc(a.admin_user_group)}`].filter(Boolean).join(" or ") + (a.local_user ? `, and the local admin` : "")
      : `<span class="pill warn">everyone</span> no admins set: everyone who signs in can change settings`)}
    ${kvRow("HTTPS", a.https ? `<span class="pill good">on</span>` : `<span class="pill bad">off</span> passwords cross the network unencrypted`)}`;
  if (!f.ad_domain.value) {   // suggest the domain from an AD scan target
    try { const t = (await api("/api/targets")).find((x) => x.kind === "ad_domain"); if (t) f.ad_domain.placeholder = t.value; } catch {}
  }
}
$("#authform").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/auth", { method: "PUT", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) }); toast("Sign-in settings saved. Test an AD sign-in before signing out."); loadAuth(); }
  catch (er) { toast(errText(er), true); }
};
$("#authtest").onclick = async () => {
  const f = await formModal(`<h3>Test an AD sign-in</h3><p class="hint">Checks the password and group membership. It doesn't sign you in or turn off the local admin.</p>
    <label>AD username<input name="username" autocomplete="off" required></label><label>Password<input name="password" type="password" autocomplete="off" required></label>`);
  if (!f) return;
  try { const r = await post("/api/auth/test", f); toast(r.output, !r.ok); } catch (er) { toast(errText(er), true); }
};

// ------------------------------------------------------------ search + drawer
$("#search").onsubmit = async (e) => {
  e.preventDefault();
  const q = $("#q").value.trim();
  if (!q) return;
  const r = await api(`/api/search?q=${encodeURIComponent(q)}`);
  drawer(`<h2>Results for “${esc(q)}”</h2>${r.port_map?.length ? `<h3>Switch location</h3><div id="sp"></div>` : ""}
    <h3>Computers</h3><div id="sd"></div><h3>Users</h3><div id="su"></div>`);
  if (r.port_map?.length) table($("#sp"), r.port_map, ["mac", "hostname", "ip", "switch_name", "port", "vlan", "last_seen"],
    { cell: { hostname: hostLink, port: (v, x) => portLink(x.switch_name, x.switch_ip, v) } });
  table($("#sd"), r.devices, null, { cell: { hostname: hostLink, last_user: userLink } });
  table($("#su"), r.users, ["username", "hostname", "last_logon", "logon_count"], { cell: { username: userLink, hostname: hostLink } });
};
function drawer(html) { $("#detail").innerHTML = html; $(".drawer-inner").classList.remove("wide"); $("#drawer").hidden = false; }
$("#close").onclick = () => ($("#drawer").hidden = true);
// opening a computer or another switch port from inside the drawer: close the drawer first so the page shows
$("#detail").addEventListener("click", (e) => { if (e.target.closest("[data-host],[data-user]")) $("#drawer").hidden = true; }, true);
$("#drawer").onclick = (e) => { if (e.target.id === "drawer") $("#drawer").hidden = true; };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#drawer").hidden = true; });

let start = "overview";
// View state lives only for this sign-in: sessionStorage, wiped at sign-in and sign-out (see clearLocalState).
try { localStorage.removeItem("tab"); start = sessionStorage.getItem("tab") || start; } catch {}
api("/api/me").then((m) => { applyMe(m); route(start); }).catch(() => route(start === "settings" ? "overview" : start));
pollStatus();
loadUpdate();

// ------------------------------------------------------------ groups of computers or users (by hand, or rule-based: IP range, OU, AD group...)
let grpData = { groups: [], fields: {}, hints: {} };
const gFields = (of) => (of === "users" ? grpData.user_fields : grpData.fields) || {};
const gHints = (of) => (of === "users" ? grpData.user_hints : grpData.hints) || {};
const gCols = (of) => (of === "users" ? grpData.user_columns : grpData.columns) || [];
loaders.groups = async () => {
  grpData = await api("/api/groups");
  table($("#grptable"), grpData.groups.map((g) => ({ ...g, act: g.name })), ["name", "of", "kind", "rule", "members", "scan_jobs", "act"], {
    sort: "name", filterEl: $("#grpfilter"),
    labels: { of: "holds", kind: "type", rule: "conditions", scan_jobs: "used by", act: "" },
    cell: {
      name: (v, r) => `<a class="link" data-gmem="${esc(v)}">${esc(v)}</a>${r.description ? `<div class="muted small">${esc(r.description)}</div>` : ""}`,
      of: (v) => v === "users" ? `<span class="pill warn">users</span>` : `<span class="pill mute">computers</span>`,
      kind: (v, r) => v === "rules" ? `<span class="pill good">rules</span>${r.manual ? ` <span class="muted small">+${r.manual} by hand</span>` : ""}` : `<span class="pill mute">by hand</span>`,
      rule: (v) => `<span class="longtext">${esc(v)}</span>`,
      scan_jobs: (v, r) => esc([...(v || []), ...(r.signin ? ["sign-in"] : [])].join(", ")),
      act: (n, r) => (r.of === "users"
        ? `<a class="link" data-gushow="${esc(n)}">Show in Users</a> · <a class="link" data-guact="${esc(n)}">Account actions</a> · <a class="link" data-gscript="${esc(n)}" title="On the computers these users signed in to in the last ${grpData.user_pc_days} days">Run script on their PCs</a> · <a class="link" data-gconf="${esc(n)}" title="On the computers these users signed in to in the last ${grpData.user_pc_days} days">Configure their PCs</a>`
        : `<a class="link" data-gshow="${esc(n)}">Show in Devices</a> · <a class="link" data-gscript="${esc(n)}">Run script</a> · <a class="link" data-gpush="${esc(n)}">Push agent</a> · <a class="link" data-gconf="${esc(n)}">Configure</a>`)
        + ` · <a class="link" data-gedit="${esc(n)}">Edit</a> · <a class="link" data-gdel="${esc(n)}">Delete</a>`,
    } });
  const el = $("#grptable"), byName = (n) => grpData.groups.find((g) => g.name === n);
  el.querySelectorAll("[data-gmem]").forEach((a) => a.onclick = () => groupMembers(a.dataset.gmem));
  el.querySelectorAll("[data-gshow]").forEach((a) => a.onclick = async () => {
    const m = (await api(`/api/groups/${encodeURIComponent(a.dataset.gshow)}/members`)).members.map((x) => x.hostname);
    if (!m.length) return toast("This group has no computers yet.", true);
    showComputers([{ field: "hostname", op: "in", value: m }], `Group ${a.dataset.gshow}`);
  });
  el.querySelectorAll("[data-gushow]").forEach((a) => a.onclick = async () => {
    const m = (await api(`/api/groups/${encodeURIComponent(a.dataset.gushow)}/members`)).members.map((x) => x.username);
    if (!m.length) return toast("This group has no users yet.", true);
    showUsers(m, `Group ${a.dataset.gushow}`);
  });
  el.querySelectorAll("[data-guact]").forEach((a) => a.onclick = () => groupUserAction(byName(a.dataset.guact)));
  el.querySelectorAll("[data-gscript]").forEach((a) => a.onclick = () => runScriptDialog({ group: a.dataset.gscript }));
  el.querySelectorAll("[data-gpush]").forEach((a) => a.onclick = () => pushAgentDialog([], a.dataset.gpush));
  el.querySelectorAll("[data-gconf]").forEach((a) => a.onclick = () => bulkToolDialog({ group: a.dataset.gconf }));
  el.querySelectorAll("[data-gedit]").forEach((a) => a.onclick = () => editGroup(byName(a.dataset.gedit)));
  el.querySelectorAll("[data-gdel]").forEach((a) => a.onclick = async () => {
    const g = byName(a.dataset.gdel), what = g.of === "users" ? "user" : "computer";
    if (!(await confirmBox(`Delete the group "${g.name}"? Its ${g.members} ${what}${g.members === 1 ? "" : "s"} stay${g.members === 1 ? "s" : ""} in ${g.of === "users" ? "AD and the Users list" : "the inventory"}; only the grouping goes.`))) return;
    try { await api(`/api/groups/${encodeURIComponent(g.name)}`, { method: "DELETE" }); toast("Group deleted."); loaders.groups(); } catch (e) { toast(errText(e), true); }
  });
};
async function groupUserAction(g) {
  const f = await formModal(`<h3>Account actions: ${esc(g.name)}</h3>
    <p class="muted">Applies to each of the group's ${g.members} user${g.members === 1 ? "" : "s"} in Active Directory, one by one, with the saved Windows credential. Each change is in the audit log.</p>
    <label>Action <select name="action"><option value="unlock">Unlock locked-out accounts</option><option value="must_change">Must change password at next logon</option>
      <option value="enable">Enable accounts</option><option value="disable">Disable accounts</option></select></label>`, true);
  if (!f) return;
  if (["disable", "must_change"].includes(f.action) && !(await confirmBox(`${f.action === "disable" ? "Disable" : "Force a password change for"} ${g.members} account${g.members === 1 ? "" : "s"} in ${g.name}?`))) return;
  try { const r = await post(`/api/groups/${encodeURIComponent(g.name)}/users/${f.action}`, {}); toast(r.output, !r.ok); } catch (e) { toast(errText(e), true); }
}
async function groupMembers(name) {
  const r = await api(`/api/groups/${encodeURIComponent(name)}/members`), g = grpData.groups.find((x) => x.name === name) || {};
  if (r.of === "users") {
    drawer(`<h2>${esc(name)}</h2><p class="muted">${g.rule ? `Users where ${esc(g.rule)}` : "Users added by hand"}</p><div id="gmemtab"></div>
      <h3>Their computers</h3><p class="muted small">Signed in to in the last ${grpData.user_pc_days} days: what Run script and Configure reach for this group.</p>
      <div class="chips">${(r.computers || []).slice(0, 200).map((h) => `<span class="chip">${hostLink(h)}</span>`).join("") || `<span class="muted">None seen</span>`}</div>`);
    table($("#gmemtab"), r.members, ["username", "display_name", "department", "title", "ou", "enabled", "locked", "how"], { sort: "username",
      labels: { display_name: "name", ou: "OU" },
      cell: { username: userLink, ou: shortOu, enabled: (v) => yesNo(v), locked: (v) => (v ? `<span class="pill bad">Locked</span>` : "") } });
    return;
  }
  drawer(`<h2>${esc(name)}</h2><p class="muted">${g.rule ? `Computers where ${esc(g.rule)}` : "Computers added by hand"}</p><div id="gmemtab"></div>`);
  table($("#gmemtab"), r.members, ["hostname", "os", "ip", "model", "ou", "last_user", "how"], { sort: "hostname",
    labels: { hostname: "name", os: "OS", ip: "IP address", last_user: "last user", ou: "OU" },
    cell: { hostname: hostLink, last_user: userLink, os: (v) => esc((v || "").replace("Microsoft ", "")),
      ou: (v) => `<span title="${esc(v)}">${esc((v || "").split(",")[0].replace("OU=", ""))}</span>` } });
}
const condRow = (of, i, c = { field: of === "users" ? "ou" : "hostname", value: "", not: false }) => `<div class="row gcond" data-i="${i}">
  <select name="cf_${i}">${Object.entries(gFields(of)).map(([k, l]) => `<option value="${k}" ${k === c.field ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>
  <select name="co_${i}" class="g-other" title="Any field of the ${of === "users" ? "Users" : "Computers"} list">${gCols(of).map((k) => `<option ${k === c.column ? "selected" : ""}>${esc(k)}</option>`).join("")}</select>
  <select name="cn_${i}" class="g-std"><option value="">is</option><option value="1" ${c.not ? "selected" : ""}>is not</option></select>
  <select name="cop_${i}" class="g-other">${Object.entries(grpData.other_ops || {}).map(([k, l]) => `<option value="${k}" ${k === (c.op || "is") ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>
  <input name="cv_${i}" value="${esc(c.value)}" placeholder="${esc(gHints(of)[c.field] || "")}" style="flex:1" list="adgrouplist" autocomplete="off">
  <a class="link" data-rmcond="${i}" title="Remove this condition">×</a></div>`;
// One condition from a row; "Other field" rows carry a column and a comparison.
function condOf(form, i) {
  const field = form[`cf_${i}`].value, value = form[`cv_${i}`].value;
  if (field !== "other") return { field, not: !!form[`cn_${i}`].value, value };
  const op = form[`cop_${i}`].value;
  return { field, column: form[`co_${i}`].value, op, not: op === "not", value: ["empty", "not_empty"].includes(op) ? "" : value };
}
const condUsed = (c) => c.value.trim() || ["empty", "not_empty"].includes(c.op);
const readConds = (form) => [...form.querySelectorAll(".gcond")].map((r) => condOf(form, r.dataset.i)).filter(condUsed);
function syncCond(row) {
  const field = row.querySelector("[name^=cf_]").value, other = field === "other", op = row.querySelector("[name^=cop_]").value;
  row.querySelectorAll(".g-other").forEach((e) => e.hidden = !other);
  row.querySelector(".g-std").hidden = other;
  const v = row.querySelector("[name^=cv_]");
  v.hidden = other && ["empty", "not_empty"].includes(op);
  if (field === "adgroup") v.setAttribute("list", "adgrouplist"); else v.removeAttribute("list");
}
// Suggestions for AD group conditions, from the groups seen in the last AD import.
let adgT;
function adGroupSuggest(input) {
  clearTimeout(adgT);
  adgT = setTimeout(async () => {
    const q = input.value.split(",").pop().trim();
    try {
      const gs = await api(`/api/ad-groups?q=${encodeURIComponent(q)}`);
      const head = input.value.includes(",") ? input.value.slice(0, input.value.lastIndexOf(",") + 1) + " " : "";
      $("#adgrouplist").innerHTML = gs.map((g) => `<option value="${esc(head + g.name)}">${esc(g.type || "")}${g.description ? " · " + esc(g.description) : ""}</option>`).join("");
    } catch {}
  }, 200);
}
async function editGroup(g = null, draft = null, of = null) {
  if (!Object.keys(grpData.fields).length) grpData = await api("/api/groups");
  of = (draft || g || {}).of || of || "computers";
  const v = draft || g || { name: "", description: "", match: "all", conditions: [], kind: "rules" };
  const noun = of === "users" ? "users" : "computers", Noun = of === "users" ? "Users" : "Computers";
  let members = draft ? (of === "users" ? draft.usernames : draft.hostnames) : [];
  if (g && !draft) members = (await api(`/api/groups/${encodeURIComponent(g.name)}/members`)).members.filter((m) => m.how !== "rules").map((m) => m.hostname || m.username);
  let n = 0;
  const first = v.conditions.length ? v.conditions : [of === "users" ? { field: "ou", value: "" } : { field: "hostname", value: "" }];
  const f = await formModal(`<h3>${g ? "Edit" : "New"} group of ${noun}</h3>
    ${g || draft ? "" : `<label>Holds <select name="of"><option value="computers" ${of === "computers" ? "selected" : ""}>Computers</option><option value="users" ${of === "users" ? "selected" : ""}>Users (AD accounts)</option></select></label>`}
    <label>Name <input name="name" value="${esc(v.name)}" placeholder="${of === "users" ? "Finance staff, Helpdesk, VPN users" : "Lab PCs, 2nd floor, OptiPlex 7010"}" required></label>
    <label>Description (optional) <input name="description" value="${esc(v.description || "")}"></label>
    <fieldset><legend><span id="gnoun">${Noun}</span> where <select name="match"><option value="all" ${v.match !== "any" ? "selected" : ""}>all of these match</option>
        <option value="any" ${v.match === "any" ? "selected" : ""}>any of these matches</option></select></legend>
      <div id="gconds">${first.map((c) => condRow(of, n++, c)).join("")}</div>
      <a class="link small" id="gaddcond">+ Add a condition</a>
      <datalist id="adgrouplist"></datalist>
      <p class="muted small">Several values in one box, separated by commas, mean "any of these". Text matches anywhere unless you use the wildcards * and ?.
        <b>AD OU</b> takes the ADUC path (corp.example.com/Staff/Finance) or a DN, and includes the OUs under it.
        <b>AD group</b> takes a group name or DN; groups inside that group count too.${grpData.ad_groups ? "" : " (No AD groups imported yet: run the AD import once after updating so AD group conditions have data.)"}
        <i>Other field...</i> filters on any column of the ${Noun} list.
        Members follow AD and the inventory: ${of === "users" ? "a user who moves OU or joins an AD group" : "a PC that moves OU, changes IP or is renamed"} joins or leaves after the next scan.
        ${of === "users" ? `Used for scripts or Configure, a user group means the computers its users signed in to in the last ${grpData.user_pc_days} days. Settings > Sign-in can let a user group sign in to NetInventory.` : ""}</p></fieldset>
    <label>Always include these ${noun} (optional; one per line or separated by commas)
      <textarea name="members" rows="3" placeholder="${of === "users" ? "jsmith" : "PC-0142"}">${esc(members.join("\n"))}</textarea></label>
    <div id="gprev" class="hint muted">Checking...</div>`, true, (form) => {
    let t;
    const cur = () => (form.of ? form.of.value : of);
    const preview = () => { clearTimeout(t); t = setTimeout(async () => {
      if (!form.isConnected) return;
      const k = cur(), list = splitHosts(form.members.value);
      try {
        const r = await post("/api/groups/preview", { name: "x", kind: k, match: form.match.value, conditions: readConds(form), hostnames: k === "users" ? [] : list, usernames: k === "users" ? list : [] });
        const w = k === "users" ? "user" : "computer";
        if (form.isConnected) $("#gprev").innerHTML = `<b>${r.count} ${w}${r.count === 1 ? "" : "s"}</b> right now${r.names.length ? `: ${esc(r.names.slice(0, 40).join(", "))}${r.count > 40 ? ", ..." : ""}` : ""}`;
      } catch (e) { if (form.isConnected) $("#gprev").textContent = errText(e); }
    }, 350); };
    const wire = () => {
      form.querySelectorAll("[data-rmcond]").forEach((a) => a.onclick = () => { a.closest(".gcond").remove(); preview(); });
      form.querySelectorAll(".gcond select[name^=cf_]").forEach((s) => s.onchange = () => { form[`cv_${s.closest(".gcond").dataset.i}`].placeholder = gHints(cur())[s.value] || ""; syncCond(s.closest(".gcond")); preview(); });
      form.querySelectorAll(".gcond select[name^=cop_]").forEach((s) => s.onchange = () => { syncCond(s.closest(".gcond")); preview(); });
      form.querySelectorAll(".gcond input[name^=cv_]").forEach((i) => i.oninput = () => { if (i.closest(".gcond").querySelector("[name^=cf_]").value === "adgroup") adGroupSuggest(i); });
      form.querySelectorAll(".gcond").forEach(syncCond);
    };
    if (form.of) form.of.onchange = () => {   // switching computers <-> users starts the conditions over
      const k = form.of.value;
      form.querySelector("#gconds").innerHTML = condRow(k, n++);
      form.querySelector("h3").textContent = `New group of ${k}`;
      form.querySelector("#gnoun").textContent = k === "users" ? "Users" : "Computers";
      form.querySelector("textarea[name=members]").placeholder = k === "users" ? "jsmith" : "PC-0142";
      wire(); preview();
    };
    form.querySelector("#gaddcond").onclick = () => { form.querySelector("#gconds").insertAdjacentHTML("beforeend", condRow(cur(), n++)); wire(); };
    form.addEventListener("input", preview); form.addEventListener("change", preview);
    wire(); preview();
  });
  if (!f) return;
  of = f.of || of;
  const list = splitHosts(f.members);
  const body = { name: f.name, description: f.description, kind: of, match: f.match, conditions: [],
    hostnames: of === "users" ? [] : list, usernames: of === "users" ? list : [] };
  for (const k of Object.keys(f)) if (k.startsWith("cf_")) {
    const i = k.slice(3), op = f[`cop_${i}`];
    const c = f[k] === "other" ? { field: "other", column: f[`co_${i}`], op, not: op === "not", value: ["empty", "not_empty"].includes(op) ? "" : f[`cv_${i}`] }
      : { field: f[k], not: !!f[`cn_${i}`], value: f[`cv_${i}`] };
    if (condUsed(c)) body.conditions.push(c);
  }
  try {
    const r = await post(`/api/groups${g ? `?old=${encodeURIComponent(g.name)}` : ""}`, body);
    const w = of === "users" ? "user" : "computer";
    toast(`Group saved: ${r.members} ${w}${r.members === 1 ? "" : "s"}.`); loaders.groups(); scriptData = null;
  } catch (e) { toast(errText(e), true); editGroup(g, { ...body, of }); }
}
$("#grpnew").onclick = () => editGroup();

// ------------------------------------------------------------ Jira
const JIRA_CAT = { new: "mute", indeterminate: "warn", done: "good" };
let jiraOn = false;    // Jira shows on the pages only once Settings > Jira is On and set up
function jiraUi(on) {
  jiraOn = !!on;
  document.body.classList.toggle("nojira", !jiraOn);
}
api("/api/jira/settings").then((c) => jiraUi(c.enabled)).catch(() => jiraUi(false));
async function jiraTypes(select, project, want) {
  if (!project) return;
  try {
    const types = await api(`/api/jira/issuetypes?project=${encodeURIComponent(project)}`);
    const pick = want && types.includes(want) ? want : types.includes("Task") ? "Task" : types[0];
    select.innerHTML = types.map((t) => `<option ${t === pick ? "selected" : ""}>${esc(t)}</option>`).join("");
  } catch (e) { toast(errText(e), true); }
}
async function jiraDialog(kind, ref) {
  let d;
  try { d = await api(`/api/jira/draft?kind=${kind}&ref=${encodeURIComponent(ref)}`); } catch (e) { return toast(errText(e), true); }
  if (!d.enabled) return toast("Jira isn't turned on. Set it up and choose On in Settings > Jira.", true);
  const f = await formModal(`<h3>Create Jira issue</h3>
    <p class="hint">Labels ${d.labels.map((l) => `<code>${esc(l)}</code>`).join(" ")} and a link back to NetInventory are added, so it shows on the Jira tab.</p>
    <label>Project <input name="project" value="${esc(d.project || "")}" placeholder="project key, like IT" required></label>
    <label>Issue type <select name="issue_type"><option>${esc(d.issue_type || "Task")}</option></select></label>
    <label>Summary <input name="summary" value="${esc(d.summary)}" maxlength="250" required></label>
    <label>Description <textarea name="description" rows="12">${esc(d.description)}</textarea></label>`, true, (form) => {
    jiraTypes(form.issue_type, d.project, d.issue_type);
    form.project.onchange = () => { form.project.value = form.project.value.trim().toUpperCase(); jiraTypes(form.issue_type, form.project.value, d.issue_type); };
    const s = form.summary; s.focus(); s.setSelectionRange(s.value.length, s.value.length);
  });
  if (!f) return;
  try {
    const r = await post("/api/jira/issue", { kind, ref, ...f });
    toast(r.output);
    drawer(`<h2>Created ${esc(r.key)}</h2><p><a class="link" href="${esc(r.url)}" target="_blank" rel="noopener">Open ${esc(r.key)} in Jira</a></p>
      <p class="muted">It's on the Jira tab of ${kind === "alert" ? "each computer in it" : "this page"} from now on.</p>`);
    const t = document.querySelector(".tab.active")?.id;
    if ((t === "asset" && $("#assettabs .active")?.dataset.atab === "jira") || (t === "userpage" && $("#usertabs .active")?.dataset.utab === "jira")) refreshActive();
  } catch (e) { toast(errText(e), true); }
}
async function jiraTab(el, kind, ref) {
  el.innerHTML = `<p class="muted"><span class="spinner tiny"></span> Asking Jira…</p>`;
  const tabBtn = document.querySelector(kind === "pc" ? `#assettabs [data-atab=jira] i` : `#usertabs [data-utab=jira] i`);
  let r;
  try { r = await api(`/api/jira/related?kind=${kind}&ref=${encodeURIComponent(ref)}`); } catch (e) { return toolErr(el, e); }
  if (!r.enabled) {
    el.innerHTML = `<p class="muted">Jira is off. It can be turned on in <a class="link" id="jiraset">Settings &gt; Jira</a>.</p>`;
    $("#jiraset").onclick = () => showTab("settings");
    return;
  }
  const open = r.issues.filter((i) => i.status_cat !== "done").length;
  if (tabBtn) tabBtn.textContent = open ? ` ${open}` : "";
  el.innerHTML = `<div class="libbar"><button id="jtnew">Create Jira issue</button>
    <span class="muted">${r.issues.length ? `${r.issues.length} most recently updated, ${open} not done` : "No related issues found."}</span>
    <span style="margin-left:auto"></span><a class="link small" href="${esc(r.search_url)}" target="_blank" rel="noopener">Open this search in Jira</a></div>
    <p class="muted small">Issues labelled from NetInventory${kind === "user" ? ", issues this user reported" : ""}, and issues that mention the name (if turned on in Settings).</p>
    <div id="jtlist"></div>`;
  $("#jtnew").onclick = () => jiraDialog(kind, ref);
  if (r.issues.length) table($("#jtlist"), r.issues, ["key", "summary", "status", "type", "assignee", "reporter", "updated"], { cell: {
    key: (v, i) => `<a class="link" href="${esc(i.url)}" target="_blank" rel="noopener">${esc(v)}</a>`,
    status: (v, i) => `<span class="pill ${JIRA_CAT[i.status_cat] || "mute"}">${esc(v)}</span>` } });
}
async function loadJira() {
  const c = await api("/api/jira/settings"), f = $("#jiraform");
  f.site.value = c.site || ""; f.email.value = c.email || ""; f.token.value = ""; f.project.value = c.project || "";
  f.match_text.checked = c.match_text; f.mode.value = c.mode;
  jiraUi(c.enabled);
  f.issue_type.innerHTML = `<option value="">Task</option>${c.issue_type ? `<option selected>${esc(c.issue_type)}</option>` : ""}`;
  $("#jiraclear").hidden = !c.token_set;
  const who = c.configured ? ` ${esc(c.site)} as ${esc(c.email)}` : "";
  $("#jirastate").innerHTML = kvRow("Status", c.mode === "off" ? `<span class="pill mute">off</span>${who}`
    : !c.configured ? `<span class="pill warn">${c.mode === "test" ? "test only" : "on"}</span> needs the site, an account e-mail and an API token`
    : c.mode === "test" ? `<span class="pill warn">test only</span>${who}, no issues are created and nothing shows on the pages`
    : `<span class="pill good">on</span>${who}`);
  if (c.token_set && c.project) jiraTypes(f.issue_type, c.project, c.issue_type);
}
const jiraBody = (f) => ({ mode: f.mode.value, site: f.site.value, email: f.email.value, token: f.token.value || null, project: f.project.value,
  issue_type: f.issue_type.value, match_text: f.match_text.checked });
$("#jiraform").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/jira/settings", { method: "PUT", body: JSON.stringify(jiraBody(e.target)) }); toast("Jira settings saved. Use Test connection to check them."); loadJira(); }
  catch (er) { toast(errText(er), true); }
};
$("#jiratest").onclick = async () => {
  try { const r = await post("/api/jira/test", {}); toast(r.output, !r.ok); } catch (er) { toast(errText(er), true); }
};
$("#jiraclear").onclick = async () => {
  if (!(await confirmBox("Remove the saved Jira API token? Creating issues and the Jira tabs stop working until a new one is saved."))) return;
  try { await api("/api/jira/settings", { method: "PUT", body: JSON.stringify({ ...jiraBody($("#jiraform")), token: null, clear_token: true }) }); loadJira(); }
  catch (er) { toast(errText(er), true); }
};
$("#jirapick").onclick = async () => {
  const f = $("#jiraform");
  let list;
  try { list = await api(`/api/jira/projects?q=${encodeURIComponent(f.project.value.trim())}`); } catch (er) { return toast(`${errText(er)} (save the site, account and token first)`, true); }
  if (!list.length) return toast("No Jira projects match. Try part of the name or key.", true);
  const pick = await formModal(`<h3>Pick the default project</h3><label>Project <select name="p">${list.map((p) => `<option value="${esc(p.key)}">${esc(p.key)}: ${esc(p.name)}</option>`).join("")}</select></label>`);
  if (!pick) return;
  f.project.value = pick.p;
  jiraTypes(f.issue_type, pick.p, null);
};
$("#jiraform").project.onchange = (e) => { e.target.value = e.target.value.trim().toUpperCase(); };


// ------------------------------------------------------------ Microsoft Intune: computer tab and Settings
const INTUNE_PILL = { compliant: "good", noncompliant: "bad", error: "bad", conflict: "bad", inGracePeriod: "warn", configManager: "mute", unknown: "mute" };
const INTUNE_LABEL = { compliant: "compliant", noncompliant: "not compliant", inGracePeriod: "in grace period", configManager: "ConfigMgr", error: "error", conflict: "conflict", unknown: "unknown" };
const intunePill = (c) => (c ? `<span class="pill ${INTUNE_PILL[c] || "mute"}">${esc(INTUNE_LABEL[c] || c)}</span>` : `<span class="muted">no compliance state</span>`);
const MATCH_LABEL = { serial: "serial number", name: "computer name", mac: "MAC address", created: "added from Intune" };
function intuneTab(el, i) {
  const gb = (x) => (x == null ? "" : `${x} GB`);
  el.innerHTML = `<div class="summary"><div class="panel"><h3>Intune device</h3>
      ${kvRow("Name in Intune", esc(i.name))}${kvRow("Compliance", intunePill(i.compliance))}
      ${kvRow("Last sync", `${fmtDate(utcLocal(i.last_sync))} <span class="muted">${agoUtc(i.last_sync)}</span>`)}
      ${kvRow("Enrolled", fmtDate(utcLocal(i.enrolled)))}${kvRow("Ownership", esc(i.owner_type))}
      ${kvRow("Managed by", esc(i.management_agent))}${kvRow("Management state", esc(i.management_state))}
      ${kvRow("Category", esc(i.category))}${kvRow("Enrollment profile", esc(i.enrollment_profile))}
      ${kvRow("Linked by", esc(MATCH_LABEL[i.match_method] || i.match_method))}
      ${kvRow("Entra device ID", `<span class="small">${esc(i.azure_ad_device_id)}</span>`)}${kvRow("Intune device ID", `<span class="small">${esc(i.intune_id)}</span>`)}
    </div><div class="panel"><h3>Primary user</h3>
      ${kvRow("User", esc(i.user_name))}${kvRow("UPN", esc(i.user_upn))}${kvRow("E-mail", esc(i.user_email))}
      <h3>Hardware and OS</h3>
      ${kvRow("OS", `${esc(i.os || "")} ${esc(i.os_version || "")}`)}${kvRow("Manufacturer", esc(i.manufacturer))}${kvRow("Model", esc(i.model))}
      ${kvRow("Serial", esc(i.serial))}${kvRow("Memory", gb(i.ram_gb))}
      ${kvRow("Storage", i.storage_total_gb ? `${gb(i.storage_free_gb)} free of ${gb(i.storage_total_gb)}` : "")}
      ${kvRow("Encrypted", i.encrypted == null ? "" : i.encrypted ? "Yes" : `<span class="pill bad">No</span>`)}${kvRow("Jailbroken", i.jailbroken && i.jailbroken !== "Unknown" ? esc(i.jailbroken) : "")}
      ${kvRow("Wi-Fi MAC", esc(i.wifi_mac))}${kvRow("Ethernet MAC", esc(i.ethernet_mac))}${kvRow("IMEI", esc(i.imei))}${kvRow("Phone", esc(i.phone))}
    </div></div>
    <h2>Apps Intune detected <span class="muted small">${i.apps.length}</span></h2>
    <div class="toolbar"><input id="itf" placeholder="Filter apps"></div><div id="itapps"></div>`;
  table($("#itapps"), i.apps, ["name", "version", "publisher", "size_mb"], { filterEl: $("#itf"), sort: "name", labels: { size_mb: "size (MB)" } });
}
let intuneTimer = null;
async function loadIntune() {
  let c;
  try { c = await api("/api/intune/settings"); } catch { return; }
  const f = $("#intuneform");
  f.enabled.checked = c.enabled; f.tenant.value = c.tenant || ""; f.client_id.value = c.client_id || ""; f.secret.value = "";
  f.every_hours.value = c.every_hours || 4; f.apps.checked = c.apps; f.fill.checked = c.fill; f.create.checked = c.create; f.entra.checked = c.entra;
  $("#intuneclear").hidden = !c.secret_set;
  $("#intuneimport").disabled = c.running;
  $("#intunestate").innerHTML = kvRow("Status", c.running ? `<span class="pill warn">importing now</span>`
      : !c.configured ? `<span class="pill mute">not set up</span>` : c.enabled ? `<span class="pill good">on</span> every ${c.every_hours} h` : `<span class="pill mute">off</span> (Import now still works)`)
    + kvRow("Devices", c.devices ? `${c.devices} from Intune: ${c.linked} linked to computers, ${c.unlinked} not matched` : "")
    + kvRow("Entra ID", c.entra_devices ? `${c.entra_devices} devices: ${c.entra_linked} linked to computers` : c.entra ? `none read yet (needs ${esc(c.entra_permission)})` : "off")
    + (c.last_run ? kvRow("Last import", `${fmtDate(utcLocal(c.last_run))} <span class="muted">${agoUtc(c.last_run)}</span><br><span class="${c.last_ok ? "" : "bad"}">${esc(c.last_result || "")}</span>`) : "");
  clearTimeout(intuneTimer);
  if (c.running) intuneTimer = setTimeout(loadIntune, 5000);
}
const intuneBody = (f) => ({ enabled: f.enabled.checked, tenant: f.tenant.value, client_id: f.client_id.value, secret: f.secret.value || null,
  every_hours: +f.every_hours.value || 4, apps: f.apps.checked, fill: f.fill.checked, create: f.create.checked, entra: f.entra.checked });
$("#intuneform").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/intune/settings", { method: "PUT", body: JSON.stringify(intuneBody(e.target)) }); toast("Intune settings saved. Use Test connection to check them."); loadIntune(); }
  catch (er) { toast(errText(er), true); }
};
$("#intunetest").onclick = async () => {
  try { const r = await post("/api/intune/test", {}); toast(r.output, !r.ok); } catch (er) { toast(errText(er), true); }
};
$("#intuneimport").onclick = async () => {
  try { const r = await post("/api/intune/import", {}); toast(r.started ? "Intune import started. The result shows here when it's done." : "An Intune import is already running."); loadIntune(); }
  catch (er) { toast(errText(er), true); }
};
// Intune devices that match no computer are in the Devices list, filtered to what came from Intune.
$("#intuneunlinked").onclick = () => showComputers([{ field: "source", op: "eq", value: "intune" }], "Intune devices that match no computer");
$("#intuneclear").onclick = async () => {
  if (!(await confirmBox("Remove the saved Intune client secret? Imports stop until a new one is saved. Devices already imported stay."))) return;
  try { await api("/api/intune/settings", { method: "PUT", body: JSON.stringify({ ...intuneBody($("#intuneform")), secret: null, clear_secret: true }) }); loadIntune(); }
  catch (er) { toast(errText(er), true); }
};

// ------------------------------------------------------------ Settings: wireless controller
const wlcFields = () => {
  const k = $("#wlcform").kind.value;
  $("#wlcpanel").querySelectorAll("[data-wlc]").forEach((el) => (el.hidden = !k || !el.dataset.wlc.split(" ").includes(k)));
};
async function loadWlc() {
  const c = await api("/api/wireless/settings"), f = $("#wlcform");
  f.kind.value = c.kind || ""; f.url.value = c.url || ""; f.user.value = c.user || ""; f.secret.value = ""; f.site.value = c.site || "";
  f.org.value = c.org || ""; f.verify_tls.checked = c.verify_tls; f.every_min.value = c.every_min || 15;
  $("#wlcclear").hidden = !c.secret_set;
  wlcFields();
  $("#wlcstate").innerHTML = kvRow("Status", c.kind ? `<span class="pill ${c.last_result && c.last_result.includes("failed") ? "bad" : "good"}">${esc(WLC_KIND[c.kind])}</span> ${c.aps} access points known`
      : `<span class="pill mute">off</span>`)
    + (c.last_poll ? kvRow("Last poll", `${fmtDate(c.last_poll)} <span class="muted">${agoUtc(c.last_poll)}</span><br>${esc(c.last_result || "")}`) : "");
}
const wlcBody = (f) => ({ kind: f.kind.value || null, url: f.url.value, user: f.user.value, secret: f.secret.value || null, site: f.site.value,
  org: f.org.value, verify_tls: f.verify_tls.checked, every_min: +f.every_min.value || 15 });
$("#wlcform").kind.onchange = wlcFields;
$("#wlcform").onsubmit = async (e) => {
  e.preventDefault();
  try { await api("/api/wireless/settings", { method: "PUT", body: JSON.stringify(wlcBody(e.target)) }); toast("Wireless controller saved. Use Test connection to check it."); loadWlc(); }
  catch (er) { toast(errText(er), true); }
};
$("#wlctest").onclick = async () => {
  try { const r = await post("/api/wireless/test", {}); toast(r.output, !r.ok); } catch (er) { toast(errText(er), true); }
};
$("#wlcpoll").onclick = async () => {
  try { const r = await post("/api/wireless/poll", {}); toast(r.output, !r.ok); loadWlc(); } catch (er) { toast(errText(er), true); }
};
$("#wlcclear").onclick = async () => {
  if (!(await confirmBox("Remove the saved controller password / API key? Polling stops until a new one is saved."))) return;
  try { await api("/api/wireless/settings", { method: "PUT", body: JSON.stringify({ ...wlcBody($("#wlcform")), secret: null, clear_secret: true }) }); loadWlc(); }
  catch (er) { toast(errText(er), true); }
};

// ------------------------------------------------------------ Logs: audit log, server log, collector runs, log files on the server
const LOG_PAGE = 200;
const logTime = (v) => `<span title="${esc(v)} UTC">${esc(fmtDate(utcLocal(v)))}</span>`;
const formQuery = (f) => new URLSearchParams([...new FormData(f)].filter(([, v]) => v !== ""));
const AUDIT_PILL = (a, r) => /^login\.failed/.test(a) ? "bad" : /^login\./.test(a) ? "good" : /^(logout|session\.)/.test(a) ? "mute"
  : /^HTTP [45]|fail/i.test(r || "") ? "bad" : "warn";
let auditRows = [], serverRows = [];
function logTab(t) {
  $("#logtabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.ltab === t));
  document.querySelectorAll(".logpane").forEach((p) => p.hidden = p.id !== `logpane-${t}`);
  try { sessionStorage.setItem("logtab", t); } catch {}
  ({ audit: () => loadAudit(), server: () => loadServerLog(), runs: loadRuns, files: loadLogFiles })[t]();
}
$("#logtabs").querySelectorAll("button").forEach((b) => b.onclick = () => logTab(b.dataset.ltab));
loaders.logs = () => { let t = "audit"; try { t = sessionStorage.getItem("logtab") || t; } catch {} logTab(t); };
const debounce = (fn, ms = 300) => { let h; return () => { clearTimeout(h); h = setTimeout(fn, ms); }; };
async function loadAudit(more = false) {
  const q = formQuery($("#auditf"));
  q.set("limit", LOG_PAGE); q.set("offset", more ? auditRows.length : 0);
  try {
    const r = await api(`/api/logs/audit?${q}`);
    auditRows = more ? auditRows.concat(r.rows) : r.rows;
    table($("#audittable"), auditRows, ["time", "actor", "action", "target", "ip", "result"], {
      labels: { actor: "who", ip: "from (IP)", result: "what changed / result" },
      cell: { time: logTime, actor: (v) => esc(v), action: (v, x) => `<span class="pill ${AUDIT_PILL(v, x.result)}">${esc(v)}</span>`,
        target: (v) => (String(v || "").startsWith("computer:") ? hostLink(v.slice(9)) : String(v || "").startsWith("user:") ? userLink(v.slice(5)) : esc(v)),
        result: (v) => `<span class="logmsg">${esc(v)}</span>` } });
    $("#auditmore").innerHTML = auditRows.length < r.total ? `<p><button class="ghost" id="auditnext">Show more (${auditRows.length} of ${r.total})</button></p>` : "";
    $("#auditnext")?.addEventListener("click", () => loadAudit(true));
  } catch (e) { $("#audittable").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; }
}
$("#auditf").oninput = debounce(() => loadAudit());
$("#auditf").onsubmit = (e) => { e.preventDefault(); loadAudit(); };
$("#auditcsv").onclick = () => { location.href = `/api/logs/audit.csv?${formQuery($("#auditf"))}`; };
const LEVEL_PILL = { WARNING: "warn", ERROR: "bad", CRITICAL: "bad", INFO: "mute", DEBUG: "mute" };
async function loadServerLog(more = false) {
  const f = $("#serverf"), q = formQuery(f);
  q.set("limit", LOG_PAGE); q.set("offset", more ? serverRows.length : 0);
  try {
    const r = await api(`/api/logs/server?${q}`);
    serverRows = more ? serverRows.concat(r.rows) : r.rows;
    const sel = f.logger, cur = sel.value;
    sel.innerHTML = `<option value="">Every part</option>` + r.loggers.map((n) => `<option ${n === cur ? "selected" : ""}>${esc(n)}</option>`).join("");
    table($("#servertable"), serverRows, ["time", "level", "logger", "message"], {
      labels: { logger: "part" },
      cell: { time: logTime, level: (v) => `<span class="pill ${LEVEL_PILL[v] || "mute"}">${esc(v)}</span>`, message: (v) => `<span class="logmsg">${esc(v)}</span>` } });
    $("#servermore").innerHTML = serverRows.length < r.total ? `<p><button class="ghost" id="servernext">Show more (${serverRows.length} of ${r.total})</button></p>` : "";
    $("#servernext")?.addEventListener("click", () => loadServerLog(true));
  } catch (e) { $("#servertable").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; }
}
$("#serverf").oninput = debounce(() => loadServerLog());
$("#serverf").onsubmit = (e) => { e.preventDefault(); loadServerLog(); };
$("#serverrefresh").onclick = () => loadServerLog();
async function loadRuns() {
  try {
    const r = await api(`/api/logs/runs?${formQuery($("#runsf"))}`);
    table($("#runstable"), r.rows, ["started", "finished", "collector", "ok", "message", "ran_by"], {
      labels: { collector: "job or collector", ok: "result", ran_by: "ran on" },
      cell: { started: logTime, finished: (v) => (v ? logTime(v) : `<span class="pill warn">running</span>`),
        ok: (v) => (v == null ? "" : `<span class="pill ${v ? "good" : "bad"}">${v ? "ok" : "failed"}</span>`),
        message: (v) => `<span class="logmsg">${esc(v)}</span>` } });
  } catch (e) { $("#runstable").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; }
}
$("#runsf").oninput = debounce(loadRuns);
$("#runsf").onsubmit = (e) => { e.preventDefault(); loadRuns(); };
async function loadLogFiles() {
  const r = await api("/api/logs/files");
  $("#logfolder").innerHTML = `Files in <code>${esc(r.folder)}</code> on the server: the service's own output and error logs, setup and update logs.`;
  $("#fileview").innerHTML = "";
  if (!r.files.length) { $("#filestable").innerHTML = `<p class="muted">No log files in that folder.</p>`; return; }
  table($("#filestable"), r.files.map((x) => ({ ...x, act: x.name })), ["name", "size", "modified", "act"], {
    labels: { act: "" },
    cell: { size: (v) => esc(fmtSize(v)), modified: logTime,
      act: (v) => `<a class="link" data-lfview="${esc(v)}">View end</a> · <a class="link" href="/api/logs/files/${encodeURIComponent(v)}?download=1" download>Download</a>` } });
  $("#filestable").querySelectorAll("[data-lfview]").forEach((a) => a.onclick = async () => {
    $("#fileview").innerHTML = `<p class="muted"><span class="spinner tiny"></span> Loading…</p>`;
    try {
      const f = await api(`/api/logs/files/${encodeURIComponent(a.dataset.lfview)}`);
      $("#fileview").innerHTML = `<h3>${esc(f.name)} <span class="muted small">(${f.size > 256000 ? "last 250 KB of " : ""}${esc(fmtSize(f.size))})</span></h3><pre class="code logtext">${esc(f.text)}</pre>`;
      const pre = $("#fileview pre"); pre.scrollTop = pre.scrollHeight;
    } catch (e) { $("#fileview").innerHTML = `<p class="pill bad longtext">${esc(errText(e))}</p>`; }
  });
}
if ($("#logs").classList.contains("active")) loaders.logs();   // opened straight on Logs (this code runs after the first route)

// ------------------------------------------------------------ remote control: NetInventory Remote (rcontrol.py, rc.html)
function rcOpen(host) {
  if (!host) return toast("No computer known for this user yet.", true);
  const w = window.open(`/static/rc.html?host=${encodeURIComponent(host)}`, `rc_${host.replace(/[^A-Za-z0-9]/g, "_")}`, "width=1320,height=860");
  if (!w) toast("The browser blocked the remote control window: allow pop-ups for this site.", true);
}
const RC_ST = { ended: "mute", connected: "good", connecting: "warn", asking: "warn", denied: "bad", failed: "bad" };
function rcSessionsTable(el, rows, withHost) {
  if (!rows.length) { el.innerHTML = `<p class="muted">No remote control sessions yet.</p>`; return; }
  const cols = [...(withHost ? ["hostname"] : []), "created", "tech", "status", "consent", "pc_user", "minutes", "reason", "end_reason", "act"];
  table(el, rows.map((r) => ({ ...r, act: r.live ? r.sid : "" })), cols, {
    labels: { created: "when", tech: "technician", consent: "how", pc_user: "user at the PC", end_reason: "ended", act: "" },
    cell: { hostname: hostLink, status: (v, r) => `<span class="pill ${RC_ST[v] || "mute"}">${esc(v)}</span>${r.view_only ? ` <span class="muted small">view only</span>` : ""}`,
      consent: (v, r) => esc(r.direct && v === "direct" ? "direct (allowed group)" : v || ""), minutes: (v) => v == null ? "" : esc(String(v)),
      act: (sid) => sid ? `<a class="link" data-rcend="${esc(sid)}">End</a>` : "" } });
  el.querySelectorAll("[data-rcend]").forEach((a) => a.onclick = async () => {
    if (!(await confirmBox("End this remote control session now?"))) return;
    try { await post(`/api/rc/sessions/${a.dataset.rcend}/end`, {}); toast("Session ended."); } catch (e) { toast(errText(e), true); }
    a.closest("table") && loadRc();
  });
}
async function rcTab(el, host) {
  el.innerHTML = `<p class="muted">Loading…</p>`;
  let d;
  try { d = await api(`/api/devices/${encodeURIComponent(host)}/rc`); } catch (e) { el.innerHTML = `<p class="pill bad">${esc(errText(e))}</p>`; return; }
  const st = !d.installed ? `<span class="pill mute">not installed</span> <a class="link" id="rcinst">Install it</a>`
    : d.status !== "active" ? `<span class="pill warn">${esc(d.status)}</span> <span class="muted small">approve it in Settings &gt; Remote control</span>`
    : d.online ? `<span class="pill good">connected</span>` : `<span class="pill bad">not connected</span> <span class="muted small">(PC off or agent stopped)</span>`;
  el.innerHTML = `<div class="kvr"><span>Remote control agent</span><div>${st} ${d.version ? `<span class="muted small">version ${esc(d.version)}</span>` : ""}</div></div>
    ${d.user ? `<div class="kvr"><span>Signed in at the PC</span><div>${esc(d.user)}</div></div>` : ""}
    ${d.always_ask ? `<div class="kvr"><span>PC policy</span><div>always asks the user (AlwaysAsk)</div></div>` : ""}
    ${d.disabled ? `<div class="kvr"><span>PC policy</span><div><span class="pill bad">remote control turned off on this PC</span></div></div>` : ""}
    <div class="row"><button id="rcgo" ${d.online && !d.disabled ? "" : "disabled"}>Remote control</button></div>
    <h4>Sessions</h4><div id="rchist"></div>`;
  rcSessionsTable($("#rchist"), d.history || [], false);
  $("#rcgo").onclick = () => rcOpen(host);
  if ($("#rcinst")) $("#rcinst").onclick = () => pushRcDialog([host]);
}
async function pushRcDialog(hosts, group = null) {
  let d, p;
  try { [d, p] = await Promise.all([api("/api/rc"), api("/api/agents/push")]); } catch (e) { return toast(errText(e), true); }
  if (!d.pin) return toast("This server isn't on HTTPS yet. The remote control agent only talks HTTPS: set up the certificate in Settings first.", true);
  const one = !group && hosts.length === 1 ? hosts[0] : null;
  const who = group ? `every computer in the group ${group}` : one || `${hosts.length} computers`;
  const f = await formModal(`<h3>Remote control agent on ${esc(who)}</h3>
    <p class="muted small">Installs (or updates) NetInventory Remote over WinRM, like other deployments. It's a separate service from the
      inventory agent; each PC gets a one-time ticket, is approved automatically and only counts as done once it has connected to this server.
      ${d.msi_local ? "" : `<b>This server has no NetInventory-Remote.msi yet: update the server first.</b>`}</p>
    <label>Install using <select name="credential_id">
      <option value="">The scan credentials (from the scan targets)${p.credential ? "" : " (none set up)"}</option>
      ${(p.accounts || []).map((a) => `<option value="${a.id}">${esc(a.name)}${a.username ? ` (${esc(a.username)})` : ""}</option>`).join("")}
      <option value="0">This server's own Windows account: ${esc(p.service_account || "")}</option></select></label>
    <label>Server address the PCs use <input name="server_url" value="${esc(p.server)}" required></label>
    <label><input type="checkbox" name="remove"> Remove the remote control agent instead</label>`, true);
  if (!f) return;
  if (!(await confirmBox(`${f.remove ? "Remove remote control from" : "Install remote control on"} ${who}?`))) return;
  try {
    const r = await post("/api/rc/push", { hostnames: hosts, group, server_url: f.server_url, remove: !!f.remove,
      credential_id: f.credential_id === "" || f.credential_id == null ? null : Number(f.credential_id) });
    toast(r.output, !r.ok);
  } catch (e) { toast(errText(e), true); }
}
async function loadRc(newToken = null) {
  let d;
  try { d = await api("/api/rc"); } catch (e) { $("#rcinfo").innerHTML = `<p class="pill bad">${esc(errText(e))}</p>`; return; }
  const s = d.settings, sel = (v, cur) => v === cur ? "selected" : "";
  $("#rcset").innerHTML = `
    <label><input type="checkbox" name="enabled" ${s.enabled ? "checked" : ""}> Remote control is on</label>
    <label>Who can use it <input name="allowed_group" value="${esc(s.allowed_group)}" placeholder="everyone who can sign in to NetInventory"></label>
    <p class="muted small">Optional AD security group (name or distinguished name, nested groups count). When set, only its members can start a session.</p>
    <label>Connect without asking <input name="direct_group" value="${esc(s.direct_group)}" placeholder="nobody: always ask the user"></label>
    <p class="muted small">AD security group whose members connect directly, without the user at the PC accepting. Everyone else's request is shown
      to the signed-in user, who has to click Yes. Membership is checked live in AD at every request; if AD can't be asked, the user is asked
      (and with "Who can use it" set, the request is refused). The local admin account always asks.</p>
    <div class="row">
      <label>The user has <input name="ask_seconds" type="number" min="10" max="300" value="${s.ask_seconds}" style="width:4.5em"> seconds to answer (then it's No)</label>
      <label>Nobody signed in <select name="nouser"><option value="allow" ${sel("allow", s.nouser)}>connect (nobody to ask)</option>
        <option value="deny" ${sel("deny", s.nouser)}>refuse</option></select></label></div>
    <div class="row">
      <label>End sessions after <input name="max_hours" type="number" min="1" max="24" value="${s.max_hours}" style="width:4em"> hours</label>
      <label>or <input name="idle_minutes" type="number" min="5" max="480" value="${s.idle_minutes}" style="width:4.5em"> minutes without input</label></div>
    <label><input type="checkbox" name="require_reason" ${s.require_reason ? "checked" : ""}> Require a reason (shown to the user and kept in the log)</label>
    <label>New PCs (installed by hand or GPO) <select name="approve">
      <option value="ad" ${sel("ad", s.approve)}>are approved if they're in Active Directory</option>
      <option value="all" ${sel("all", s.approve)}>are always approved</option>
      <option value="manual" ${sel("manual", s.approve)}>wait for my approval</option></select></label>
    <div class="row"><button>Save</button><button type="button" class="ghost" id="rccheck">Check my access</button></div>`;
  $("#rcset").onsubmit = async (e) => {
    e.preventDefault(); const f = e.target;
    try {
      await api("/api/rc/settings", { method: "PUT", body: JSON.stringify({ enabled: f.enabled.checked, allowed_group: f.allowed_group.value.trim(),
        direct_group: f.direct_group.value.trim(), ask_seconds: +f.ask_seconds.value, nouser: f.nouser.value, max_hours: +f.max_hours.value,
        idle_minutes: +f.idle_minutes.value, require_reason: f.require_reason.checked, approve: f.approve.value }) });
      toast("Remote control settings saved.");
    } catch (er) { toast(errText(er), true); }
  };
  $("#rccheck").onclick = async () => { try { const r = await post("/api/rc/check", {}); toast(r.output, !r.allowed); } catch (e) { toast(errText(e), true); } };
  const cmd = (tok) => `msiexec /i NetInventory-Remote.msi /qn SERVER=${d.server} TOKEN=${tok}${d.pin ? ` PIN=${d.pin}` : ""}`;
  $("#rcinfo").innerHTML = `
    ${!d.pin ? `<p class="pill bad longtext">This server isn't on HTTPS. The remote control agent only talks HTTPS with a pinned certificate: set up the certificate first.</p>` : ""}
    <div class="kvr"><span>Push</span><div>Select PCs in Devices and click <b>Push remote control</b>, or <b>Install or update remote control</b> on a PC's page.</div></div>
    <div class="kvr"><span>Download</span><div><a class="link" href="${esc(d.msi_url)}" download="NetInventory-Remote.msi">NetInventory-Remote.msi</a> <span class="muted small">(for GPO, Intune or a script)</span></div></div>
    <div class="kvr"><span>Enrollment token</span><div>${newToken ? `<code>${esc(newToken)}</code> <span class="pill warn">shown once: copy it now</span>`
      : d.token.set ? `set ${esc(fmtDate(d.token.created))}, ends in <code>…${esc(d.token.hint)}</code>` : `<span class="muted">none (pushes don't need one)</span>`}
      <button class="ghost small" id="rctok">${d.token.set ? "New token" : "Create token"}</button>${d.token.set ? ` <button class="ghost small" id="rctokoff">Turn off enrollment</button>` : ""}
      <div class="muted small">Separate from the inventory agent's token. Only for installs by hand or GPO.</div></div></div>
    ${newToken ? `<div class="kvr"><span>Install command</span><div><code class="small">${esc(cmd(newToken))}</code></div></div>` : ""}
    <p class="muted small">GPO: <code>HKLM\\SOFTWARE\\Policies\\NetInventory\\Remote</code> takes <code>Server</code>, <code>EnrollToken</code>, <code>Pin</code> (strings),
      and on PCs that need it <code>AlwaysAsk</code>=1 (always ask the user, whatever the group) or <code>Disabled</code>=1 (no remote control) as DWORDs.</p>`;
  $("#rctok").onclick = async () => {
    if (d.token.set && !(await confirmBox("Make a new remote control enrollment token? The old one stops working for new PCs."))) return;
    const r = await post("/api/rc/token", {}); loadRc(r.token);
  };
  if ($("#rctokoff")) $("#rctokoff").onclick = async () => { if (await confirmBox("Turn off remote control enrollment by token? Pushes still work.")) { await api("/api/rc/token", { method: "DELETE" }); loadRc(); } };
  const AST = { active: "good", pending: "warn", revoked: "bad" };
  if (!d.agents.length) $("#rcagents").innerHTML = `<p class="muted">No remote control agents yet.</p>`;
  else table($("#rcagents"), d.agents.map((a) => ({ ...a, act: a.id })), ["hostname", "status", "online", "user", "version", "last_seen", "last_ip", "act"], {
    labels: { online: "connected", user: "signed in", last_seen: "last seen", last_ip: "from", act: "" },
    cell: { hostname: hostLink, status: (v, r) => `<span class="pill ${AST[v] || "mute"}">${esc(v)}</span>${r.note ? `<div class="muted small">${esc(r.note)}</div>` : ""}${r.disabled ? ` <span class="pill bad">off by PC policy</span>` : r.always_ask ? ` <span class="pill mute">always asks</span>` : ""}`,
      online: (v) => v ? `<span class="pill good">yes</span>` : `<span class="muted">no</span>`, last_seen: (v) => esc(fmtDate(v) || ""),
      act: (id, r) => [r.status === "pending" ? `<a class="link" data-rca="approve" data-id="${id}">Approve</a>` : "",
        `<a class="link" data-rca="revoke" data-id="${id}">Revoke</a>`].filter(Boolean).join(" · ") } });
  $("#rcagents").querySelectorAll("[data-rca]").forEach((a) => a.onclick = async () => {
    if (a.dataset.rca === "revoke" && !(await confirmBox("Revoke this PC's remote control agent? It disconnects now and can't connect again until it's pushed again."))) return;
    try { toast((await post(`/api/rc/agents/${a.dataset.id}/${a.dataset.rca}`, {})).output); } catch (e) { toast(errText(e), true); }
    loadRc();
  });
  rcSessionsTable($("#rcsessions"), d.sessions || [], true);
}
