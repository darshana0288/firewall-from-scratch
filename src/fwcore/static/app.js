"use strict";
const PORT_ZONES = ["WAN", "LAN", "DMZ", "MGMT"], ZONES = [...PORT_ZONES, "VPN"], VPN = "vpn0", OPENVPN = "ovpn0", IKE = "ike0", OPENVPN_SITE = "ovs-";
const INSIDE = "INSIDE", ANY = "ANY", RULE_ZONES = [...ZONES, INSIDE, ANY];  // a rule may name several zones at once
const ZONE_HELP = { WAN: "the internet", LAN: "your devices", DMZ: "public servers", MGMT: "admin access", VPN: "your devices elsewhere", [INSIDE]: "every zone except the internet", [ANY]: "every zone, also the internet" };
const ZONE_NAMES = { [INSIDE]: "All your zones", [ANY]: "Everywhere" }, zoneName = (z) => ZONE_NAMES[z] || z;
const inZone = (wanted, z) => wanted === z || wanted === ANY || (wanted === INSIDE && z !== "WAN");
const ROLES = {
  Admin: "can do everything", Operator: "can change the firewall, but not the users", Auditor: "can see everything except the users, and change nothing",
};
const ACTIONS = { allow: "Allow", deny: "Block silently", reject: "Block and answer" };
const EMPTY = {
  version: 1, interfaces: {}, management: { zones: ["MGMT"], tcp_ports: [22, 443] }, addresses: [], address_groups: [],
  services: [], rules: [], outbound_nat: [], port_forwards: [], isolated: [],
  isolated_devices: [], friction: [], guest_networks: [], interface_addresses: {},
  port_groups: [], port_logins: {}, inside_rules: [], vlans: [], device_vlans: {}, vlan_switches: [], vlan_others: "main", vpn: null, vpn_users: [], vpn_groups: [], vpn_devices: [], openvpn: null, ike: null, vpn_sites: [], network_services: {}, reservations: [], dns_servers: [], routes: [], dns_filter: null, activity: null, countries: null, block_page: null, blocked: null, decoys: [], failover: null, wan_choices: [], limits: [], secure_dns: null, network_templates: [], vpn_services: [], device_info: [],
  address_lists: [], one_to_one: [], nat_reflection: false, wan_guard: null, line_speeds: {}, priorities: [], dns_names: [], dnssec: false, time_server: null, mdns: null, dynamic_dns: [], notices: [], syslog: null, ipv6: null, auto_backup: null, guest_portal: null, ipsec_sites: [], openvpn_sites: [], routing: null, intrusion: null, pair: null, websites: [], flow_export: null, sign_in_server: null, other_firewalls: [], watched_by: null, settings_given: [], settings_from: null,
};
const app = document.getElementById("app");
let session = null, live = null, draft = null, audit = [], traffic = [], leases = [], users = [], versions = [], older = null, pageCertificate = null, settled = null, blocked = null, refused = null, places = null, lookAt = null, everything = { Log: null, History: null }, vpn = { devices: [], services: [] }, filter = { zone: "", action: "", Log: "", History: "", Devices: "", Blocked: "", Threats: "", why: "", network: "", online: "", family: "", shape: "list" }, page = "Dashboard", deadline = 0, pendingSeen = null, offline = false, renew = false, moreVersions = false;

/* ---------- small helpers ---------- */

// Text always goes in as text, never as HTML.
function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && key !== "list") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}
const clone = (value) => JSON.parse(JSON.stringify(value));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const button = (text, onclick, kind = "", more = {}) => h("button", { type: "button", className: kind, onclick, ...more }, text);
const stored = {
  get: (key) => JSON.parse(sessionStorage.getItem(key) || "null"),
  set: (key, value) => value === null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, JSON.stringify(value)),
};

async function call(path, data, background = false, patience = 20000) {
  const options = { headers: {}, signal: AbortSignal.timeout(background ? 5000 : patience) };
  if (background) options.headers["X-Background"] = "1";
  if (data !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    if (session && session.csrf) options.headers["X-CSRF-Token"] = session.csrf;
    options.body = JSON.stringify(data);
  }
  let reply, body;
  try {
    reply = await fetch(path, options);
    body = await reply.json();
    offline = false;
  } catch {
    offline = true;
    throw new Error("The firewall did not answer. Check your connection and try again.");
  }
  if (reply.status === 401 && session && session.user) {
    session = null;
    start();
  }
  if (!reply.ok) throw new Error(body.error);
  return body;
}

// Runs a form's action, shows what went wrong, and prevents double clicks.
function form(fields, submitText, action, cancel) {
  const problem = h("p", { className: "error", role: "alert" });
  const submit = h("button", { className: "main" }, submitText);
  return h("form", {
    noValidate: true,
    onsubmit: async (event) => {
      event.preventDefault();
      problem.textContent = "";
      submit.disabled = true;
      try { await action(new FormData(event.target)); } catch (error) { problem.textContent = error.message; }
      submit.disabled = false;
    },
  }, fields, problem, h("div", { className: "actions" }, cancel && button("Cancel", cancel), submit));
}
const field = (label, input, hint) => h("label", { className: "field" }, label, input, hint && h("span", { className: "hint" }, hint));
const input = (name, more = {}) => h("input", { name, autocomplete: "off", ...more });

function dialog(title, build) {
  const box = h("dialog", { onclose: () => box.remove() });
  box.append(h("h2", {}, title), ...[build(() => box.close())].flat());
  document.body.append(box);
  box.showModal();
}

const canChange = () => session.role !== "Auditor";

/* ---------- signed out ---------- */

const OTP = { inputMode: "numeric", autocomplete: "one-time-code", maxLength: 7 };

function gate(title, ...content) {
  app.replaceChildren(h("div", { className: "door" }, lookButton(), h("p", { className: "product" }, "Firewall"), h("div", { className: "gate" }, h("h1", {}, title), ...content.filter(Boolean))));
}

function showLogin() {
  if (!session.has_admin) {
    return gate("Create the admin login", h("p", {}, "On the firewall, run this command and open the link it prints:"),
      h("pre", {}, "sudo fwctl setup-code"));
  }
  gate("Sign in", form([
    field("User name", input("user", { autocomplete: "username" })),
    field("Password", input("password", { type: "password", autocomplete: "current-password" })),
    field("Phone code", input("otp", OTP), "The 6 digits from your authenticator app"),
  ], "Sign in", async (data) => {
    await call("/api/login", Object.fromEntries(data));
    location.reload();  // an update ends the sessions, and this tab may still have the old page
  }));
}

async function showSetup(code) {
  let made;
  try { made = await call("/api/setup/start", { code }); } catch (error) {
    return gate("Create your login", h("p", { className: "error" }, error.message));
  }
  gate(made.user ? `Welcome, ${made.user}` : "Create the admin login",
    made.user && h("p", {}, `Create your login for the firewall. Your role is ${made.role}, which ${ROLES[made.role]}.`),
    h("p", {}, "Scan this with an authenticator app on your phone, such as 1Password or Google Authenticator."),
    h("img", { src: made.qr, alt: "QR code for your authenticator app" }),
    h("details", {}, h("summary", {}, "Can't scan it?"), h("p", {}, "Type this key into the app: ", h("code", {}, made.secret))),
    form([
      field("User name", input("user", { autocomplete: "username", value: made.user || "admin", readOnly: Boolean(made.user) })),
      made.outside ? field("Password", input("password", { type: "password", autocomplete: "current-password" }), "The one that you have for your other work here") : [
        field("Password", input("password", { type: "password", autocomplete: "new-password" }), "At least 12 characters. Do not reuse another password"),
        field("Password again", input("again", { type: "password", autocomplete: "new-password" }))],
      field("Phone code", input("otp", OTP), "The 6 digits the app shows now"),
    ], "Create login", async (data) => {
      if (!made.outside && data.get("password") !== data.get("again")) throw new Error("The two passwords are different.");
      await call("/api/setup/finish", { code, user: data.get("user"), password: data.get("password"), otp: data.get("otp") });
      history.replaceState(null, "", "/");
      await start();
    }));
}

// The page itself proves that it still reaches the firewall after a change: over a new connection, until it works or the time is up.
// Without this proof the firewall takes the old settings back, so nobody locks himself out.
async function keep(token, until) {
  for (;;) {
    try { return await call("/api/confirm", { token }, true); } catch (error) {
      if (Date.now() > until) throw error;
      await new Promise((done) => setTimeout(done, 1500));
    }
  }
}

let keeping = null;
function keepMine() {
  const mine = stored.get("confirm");
  if (!mine || mine.keeps || !live.pending || mine.version !== live.pending || mine.move && mine.move.address || keeping === mine.token) return;
  keeping = mine.token;
  keep(mine.token, deadline || Date.now() + 90000).then(() => { if (session && session.user) refresh(true).catch(() => {}); }).catch(() => {}).finally(() => { keeping = null; });
}

async function showConfirm(token) {
  gate("Checking the new address", h("p", {}, "This page loaded at the new address. It now tells the firewall that the change works."));
  try {
    const done = await keep(token, Date.now() + 12000);
    history.replaceState(null, "", "/");
    gate(`Version ${done.version} is in use`, h("p", {}, "The change works and stays, also after a restart."), button("Open the firewall", start, "main"));
  } catch (error) { gate("The change could not be kept", h("p", { className: "error" }, error.message), button("Try again", () => showConfirm(token), "main")); }
}

/* ---------- configuration: checks and wording ---------- */

// A copy, so editing the draft never changes what we compare it with.
const active = () => clone({ ...EMPTY, ...live.config });
const isChanged = () => !same(draft, active());

function save() {
  stored.set("draft", isChanged() ? draft : null);
  render();
}

// Changes that take access away should also end connections that are already open.
function takesAccessAway() {
  const old = active(), has = (list, item) => list.some((other) => same(other, item));
  return old.rules.some((r) => r.action === "allow" && !has(draft.rules, r)) ||
    draft.rules.some((r) => r.action !== "allow" && !has(old.rules, r)) ||
    !same(old.rules.map((r) => r.name), draft.rules.map((r) => r.name).slice(0, old.rules.length)) ||
    old.port_forwards.some((f) => !has(draft.port_forwards, f)) ||
    ["interfaces", "management", "addresses", "address_groups", "services", "isolated", "isolated_devices", "guest_networks", "interface_addresses", "vpn", "dns_filter", "countries", "failover", "network_templates", "address_lists", "one_to_one", "wan_guard", "ipv6"].some((key) => !same(old[key], draft[key]));
}

const words = (list, none) => list && list.length ? list.join(", ") : none;

function numberOr(text) {
  const value = text.trim();
  return /^[0-9]+$/.test(value) ? Number(value) : value;
}
const ports = (text) => text.split(",").map(numberOr).filter((p) => p !== "");

// Everything that is set for a VLAN goes along when its port or number changes, and goes away with it.
const vlanPort = (v) => `${v.port}.${v.id}`;
function moveVlan(from, to = null) {
  for (const settings of [draft.interfaces, draft.interface_addresses, draft.network_services]) {
    if (to && from !== to && settings[from] !== undefined) settings[to] = settings[from];
    if (from !== to) delete settings[from];
  }
  if (to && from !== to) {  // what an internet port has
    if (draft.failover && draft.failover.backup === from) draft.failover = { ...draft.failover, backup: to };
    for (const item of [...draft.wan_choices, ...draft.one_to_one]) if (item.port === from) item.port = to;
    if (draft.ipv6 && draft.ipv6.port === from) draft.ipv6 = { ...draft.ipv6, port: to };
    if (draft.line_speeds[from]) { const { [from]: speed, ...rest } = draft.line_speeds; draft.line_speeds = { ...rest, [to]: speed }; }
  }
  for (const [mac, item] of Object.entries(draft.device_vlans)) {
    if (item.vlan === from && to) item.vlan = to;
    else if (item.vlan === from) delete draft.device_vlans[mac];
  }
  draft.rules = draft.rules.filter((r) => ["from_networks", "to_networks"].every((key) => {
    if (!(r[key] || []).includes(from)) return true;
    r[key] = r[key].flatMap((name) => name !== from ? name : to || []);
    return r[key].length;  // an empty list would mean the whole zone
  }));
  for (const s of [...draft.vpn_sites, ...draft.ipsec_sites, ...draft.openvpn_sites]) if ((s.ours || []).includes(from)) s.ours = s.ours.flatMap((name) => name !== from ? name : to || []);
  for (const kind of ["ipsec_sites", "openvpn_sites"]) draft[kind] = draft[kind].filter((s) => s.ours.length);
  if (draft.routing) {
    const { announce, ospf, bgp, rip } = draft.routing, swap = (names) => names.flatMap((name) => name !== from ? name : to || []);
    const next = { announce: swap(announce), ospf: ospf && swap(ospf.networks).length ? { ...ospf, networks: swap(ospf.networks) } : null, bgp, rip: rip && swap(rip.networks).length ? { ...rip, networks: swap(rip.networks) } : null };
    draft.routing = next.ospf || next.bgp || next.rip ? next : null;
  }
  if (draft.pair && draft.pair.addresses && draft.pair.addresses[from] && from !== to) {
    const { [from]: moved, ...rest } = draft.pair.addresses;
    draft.pair = { ...draft.pair, addresses: to ? { ...rest, [to]: moved } : rest };
  }
  if (draft.intrusion && draft.intrusion.networks.includes(from)) {
    const networks = draft.intrusion.networks.flatMap((name) => name !== from ? name : to || []);
    draft.intrusion = networks.length ? { ...draft.intrusion, networks } : null;
  }
  for (const kind of ["limits", "network_templates", "vpn_groups", "inside_rules"]) {
    for (const item of draft[kind]) if ((item.networks || []).includes(from)) item.networks = item.networks.flatMap((name) => name !== from ? name : to || []);
    if (kind === "inside_rules") draft.inside_rules = draft.inside_rules.filter((r) => r.networks.length);
    if (kind === "limits") draft.limits = draft.limits.filter((l) => (l.networks || []).length || (l.devices || []).length);
  }
  for (const key of ["dns_filter", "activity", "time_server", "mdns", "ipv6", "guest_portal", "flow_export"]) {
    const kept = key === "ipv6" && draft.ipv6 && draft.ipv6.openings, without = key === "ipv6" && draft.ipv6 && draft.ipv6.nat64;
    if (from !== to && networkOff(key, from) && to) draft[key] = { ...draft[key], networks: [...(draft[key] || { networks: [] }).networks, to], ...(kept && { openings: kept.map((o) => o.network === from ? { ...o, network: to } : o) }), ...(without && { nat64: without.map((other) => other === from ? to : other) }) };
  }
  for (const key of ["time_server", "mdns", "guest_portal", "flow_export"]) if (draft[key] && !draft[key].networks.length) draft[key] = null;
}

function rename(kind, from, to) {
  if (kind === "notices" && draft.auto_backup && draft.auto_backup.notice === from) draft.auto_backup.notice = to;
  if (!["addresses", "address_groups", "address_lists", "services", "vpn_users", "vpn_groups"].includes(kind)) return;
  const swap = (list) => (list || []).map((name) => name === from ? to : name);
  if (kind === "vpn_users") keysOf(from).forEach((key) => { key.user = to; });
  if (kind === "vpn_groups") draft.vpn_users.forEach((u) => { u.groups = swap(u.groups); });
  draft.vpn_groups.forEach((g) => { const key = kind === "services" ? "services" : "devices"; g[key] = swap(g[key]); });
  if (kind === "services") [...draft.vpn_sites, ...draft.ipsec_sites, ...draft.openvpn_sites].forEach((s) => { s.services = swap(s.services); });
  if (kind !== "services") draft.priorities.forEach((p) => { p.devices = swap(p.devices); });
  for (const rule of [...draft.rules, ...draft.inside_rules, ...draft.wan_choices, ...draft.priorities]) {
    if (kind === "services" && rule.services) rule.services = swap(rule.services);
    if (kind !== "services" && rule.source) rule.source = swap(rule.source);
    if (kind !== "services" && rule.destination) rule.destination = swap(rule.destination);
  }
  if (kind !== "services") {
    draft.address_groups.forEach((group) => { group.members = swap(group.members); });
    draft.isolated = swap(draft.isolated);
    draft.isolated_devices.forEach((d) => { [d.address] = swap([d.address]); });
    [...draft.limits, ...draft.network_templates].forEach((l) => { if (l.devices) l.devices = swap(l.devices); });
    draft.friction.forEach((d) => { if (d.devices) d.devices = swap(d.devices); });
    if (draft.guest_portal) draft.guest_portal.exempt = swap(draft.guest_portal.exempt);
    if (draft.dns_filter) draft.dns_filter = { ...draft.dns_filter, skip: swap(draft.dns_filter.skip), allow_for: dnsFilter().allow_for.map((e) => ({ ...e, devices: swap(e.devices) })) };
  }
}

/* ---------- editing one item ---------- */

const NAME = { key: "name", label: "Name", hint: "Letters, digits, - and _. Start with a letter" };
const zone = (key, label, zones = ZONES) => ({ key, label, type: "select", options: () => zones.map((z) => [z, `${zoneName(z)}, ${ZONE_HELP[z]}`]) });
const KINDS = {
  rules: {
    title: "rule", fields: [NAME, zone("src_zone", "From", RULE_ZONES), zone("dst_zone", "To", RULE_ZONES),
      { key: "source", label: "Source devices", type: "devices", lists: true, hint: "Devices, groups and address lists. Empty means any" },
      { key: "destination", label: "Destination devices", type: "devices", lists: true, macs: false, hint: "Empty means any" },
      { key: "from_networks", label: "Only from these networks", type: "networks", wan: true, hint: "For a rule about a part of the zone. None ticked means the whole zone" },
      { key: "to_networks", label: "Only to these networks", type: "networks", wan: true, hint: "None ticked means the whole zone" },
      { key: "services", label: "Services", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means any" },
      { key: "action", label: "What to do", type: "select", options: () => Object.entries(ACTIONS) },
      { key: "schedule", label: "When", type: "schedule" },
      { key: "log", label: "Write matches to the log", type: "bool" },
      { key: "enabled", label: "Rule is on", type: "bool", initial: true }],
  },
  inside_rules: {
    title: "rule inside a network", fields: [{ ...NAME, hint: "Of your choice, for example cameras-alone. Letters, digits, - and _" },
      { key: "networks", label: "In these networks", type: "networks" },
      { key: "action", label: "What to do", type: "select", options: () => [["deny", "Block"], ["allow", "Allow"]] },
      { key: "source", label: "From these devices", type: "devices", ips: false, hint: "By hardware address, or groups of them. Empty means every device" },
      { key: "destination", label: "To these devices", type: "devices", ips: false, hint: "Empty means everything, also the firewall and the internet" },
      { key: "kind", label: "Traffic", type: "select", options: () => Object.entries(INSIDE_KIND) }],
  },
  port_forwards: {
    title: "port forward", fields: [NAME,
      { key: "protocol", label: "Protocol", type: "select", options: () => [["tcp", "TCP"], ["udp", "UDP"]] },
      { key: "port", label: "Port on the internet side", type: "number" },
      zone("to_zone", "Send to zone", ["DMZ", "LAN"]),
      { key: "to_address", label: "Send to address", type: "device", names: false, hint: "For example 10.2.0.10" },
      { key: "to_port", label: "Port on that device", type: "number", optional: true, hint: "Leave empty to use the same port" },
      { key: "log", label: "Write matches to the log", type: "bool" }],
  },
  wan_choices: {
    title: "traffic for an internet port", fields: [{ ...NAME, hint: "Of your choice, for example tv or backups. Letters, digits, - and _" },
      { key: "source", label: "Devices", type: "devices", hint: "Devices and groups. Empty means all of them" },
      { key: "services", label: "Only these services", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means all" },
      { key: "destination", label: "Only to these addresses", type: "devices", macs: false, hint: "On the internet. Empty means everywhere" },
      { key: "port", label: "Send it through", type: "select", options: () => Object.keys(draft.interfaces).filter((p) => draft.interfaces[p] === "WAN").sort().map((p) => [p, `${p}, ${draft.failover && draft.failover.backup === p ? "backup" : "main"}`]) }],
  },
  priorities: {
    title: "priority", fields: [{ ...NAME, hint: "Of your choice, for example calls or backups. Letters, digits, - and _" },
      { key: "devices", label: "Devices", type: "devices", hint: "Devices and groups. Empty means all of them" },
      { key: "services", label: "Only these services", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means all" },
      { key: "level", label: "When the line is full, it", type: "select", options: () => [["first", "goes first"], ["last", "goes last"]] }],
  },
  one_to_one: {
    title: "1:1 NAT", fields: [NAME, { key: "port", label: "Internet port", type: "select", options: () => wanPorts().map((p) => [p, p]) },
      { key: "public", label: "Public address", hint: "Another one from your provider, not the address that the firewall itself uses" }, { key: "address", label: "Device that gets it", type: "device", names: false, hint: "Its address in your network. Give the device a fixed one" }],
  },
  address_lists: {
    title: "address list", fields: [{ ...NAME, hint: "Of your choice, for example attackers. Letters, digits, - and _" },
      { key: "url", label: "Address of the list", offers: KNOWN_LISTS, hint: "Click into the field for well-known lists. Any text file with one IPv4 address, network or range per line works" }],
  },
  dns_names: {
    title: "name", fields: [{ key: "name", label: "Name", hint: "For example nas or cloud.home.lan" }, { key: "address", label: "Leads to", type: "device", names: false, hint: "An IP address" },
      { key: "everything", label: "Every name under it leads there too", type: "bool" }],
  },
  websites: {
    title: "website", fields: [NAME, { key: "host", label: "Name that people type", hint: "For example cloud.duckdns.org, without https. It must lead to your internet address" },
      { key: "to_address", label: "Address of the server", type: "device", names: false, hint: "The device in your network that has the website" },
      { key: "to_port", label: "Port on the server", type: "number", initial: 80, hint: "Many use 80, 8080 or 443" },
      { key: "https", label: "The server itself uses https", type: "bool" },
      { key: "more", label: "More servers with the same website", type: "words", optional: true, hint: "Only if you have several. Their addresses, with the same port, for example 192.168.50.21" },
      { key: "spread", label: "These servers", type: "select", options: () => Object.entries(SITE_SPREAD), hint: "Counts only with more servers. One that does not answer is left out until it is back" }],
  },
  dynamic_dns: {
    title: "dynamic DNS name", fields: [NAME, { key: "provider", label: "Service", type: "select", options: () => Object.entries(DNS_PROVIDERS) }, { key: "host", label: "Your name there", hint: "For example myhouse.duckdns.org" },
      { key: "user", label: "User name", only: { provider: ["noip", "dyndns", "ovh"] } }, { key: "secret", label: "Password or token", type: "secret", hint: "For DuckDNS and dynv6 the token on their page, for Cloudflare an API token with the right to edit DNS" }],
  },
  notices: {
    title: "notification", fields: [NAME, { key: "kind", label: "How", type: "select", options: () => Object.entries(NOTICE_KINDS) },
      { key: "to", label: "Send it to", only: { kind: ["email"] }, hint: "An email address" }, { key: "server", label: "Mail server for sending", only: { kind: ["email"] }, hint: "For example smtp.gmail.com" },
      { key: "port", label: "Its port", type: "number", initial: 587, only: { kind: ["email"] }, hint: "587 or 465. Both are encrypted" }, { key: "user", label: "User name there", only: { kind: ["email"] }, hint: "Mostly your email address" },
      { key: "sender", label: "Sender", optional: true, only: { kind: ["email"] }, hint: "Leave empty if the user name is your email address" },
      { key: "secret", label: "Password", type: "secret", only: { kind: ["email"] }, hint: "Gmail and others need an “app password” that you make in your account there" },
      { key: "to", label: "Chat ID", only: { kind: ["telegram"] }, hint: "Send a message to your bot, then ask @userinfobot for your ID" }, { key: "secret", label: "Token of your bot", type: "secret", only: { kind: ["telegram"] }, hint: "@BotFather in Telegram makes a bot and gives you the token" },
      { key: "to", label: "User key", only: { kind: ["pushover"] } }, { key: "secret", label: "API token of your application", type: "secret", only: { kind: ["pushover"] } },
      { key: "secret", label: "Web address (webhook)", type: "secret", only: { kind: ["webhook"] }, hint: "It is kept secret, because whoever has it can write there" },
      { key: "events", label: "Tell me when", type: "multi", options: () => Object.keys(NOTICE_EVENTS), names: NOTICE_EVENTS, preset: ["internet"] }],
  },
  outbound_nat: {
    title: "outbound translation", fields: [NAME, zone("src_zone", "Traffic from", ["LAN", "DMZ", "MGMT", "VPN"]),
      { key: "snat_to", label: "Fixed internet address", optional: true, hint: "Leave empty to use the firewall's own address" }],
  },
  isolated_devices: {
    title: "isolated device", save: "Isolate", fields: [{ key: "address", label: "Device or group", type: "device", hint: "An IP address, a hardware (MAC) address or the name of a group" }, NAME],
  },
  friction: {
    title: "Friction Mode", fields: [{ ...NAME, hint: "Of your choice, for example kids-tiktok. Letters, digits, - and _" },
      { key: "devices", label: "Devices and groups", type: "devices", hint: "Tick one or more. Make groups on the Objects page" },
      { key: "apps", label: "What to interrupt", type: "scope" }, { key: "sites", label: "Other sites", type: "sites" },
      { key: "schedule", label: "When", type: "schedule" },
      { key: "works", label: "Works for about, in seconds", type: "number", initial: 40 }, { key: "stops", label: "Then stops for about, in seconds", type: "number", initial: 15, hint: "Each time is a little different, up to half shorter or longer" }],
  },
  limits: {
    title: "speed limit", fields: [{ ...NAME, hint: "Of your choice, for example kids or cameras. Letters, digits, - and _" },
      { key: "networks", label: "Whole networks and VLANs", type: "networks" },
      { key: "devices", label: "Devices and groups", type: "devices", hint: "Tick one or more. Make groups on the Objects page" },
      { key: "down", label: "Download, in Mbit/s", type: "decimal", optional: true, hint: "For example 10. A video in HD needs about 5. Empty means no limit" },
      { key: "up", label: "Upload, in Mbit/s", type: "decimal", optional: true, hint: "For example 2. Empty means no limit" },
      { key: "together", label: "All of them together share this speed (otherwise each device gets it)", type: "bool" },
      { key: "schedule", label: "When", type: "schedule" }],
  },
  decoys: {
    title: "decoy", fields: [{ ...NAME, hint: "What it looks like, for example nas or camera" }, { key: "address", label: "Address", hint: "A free one in one of your networks, for example 192.168.60.250. Not one that DHCP gives out" }],
  },
  guest_networks: {
    title: "guest network", fields: [NAME, zone("zone", "Zone the guests are in", ["LAN", "DMZ", "MGMT"]),
      { key: "address", label: "Guest addresses", hint: "One device, a range or a network, such as 10.1.0.128/25" }],
  },
  reservations: {
    title: "device", fields: [{ ...NAME, hint: "Letters, digits and -. The device also answers to this name with .lan at the end" },
      { key: "mac", label: "Hardware (MAC) address", type: "device", by: "mac", names: false, hint: "For example 00:15:5d:01:02:03" },
      { key: "address", label: "IP address it always gets", hint: "For example 192.168.50.20" }],
  },
  vlans: {
    title: "VLAN", fields: [{ ...NAME, hint: "For example guests or cameras" },
      { key: "port", label: "On port", type: "select", options: () => Object.keys(draft.interface_addresses).filter((p) => !draft.vlans.some((v) => vlanPort(v) === p)).sort().map((p) => [p, p]) },
      { key: "id", label: "VLAN number", type: "number", hint: "1 to 4094. Your switch must use the same number" },
      { key: "priority", label: "Priority (802.1p)", type: "number", optional: true, hint: "0 to 7. Only if your internet provider asks for one. Leave it empty otherwise" }],
  },
  vlan_switches: {
    title: "switch or access point", fields: [{ ...NAME, hint: "Of your choice, for example office-switch. Letters, digits, - and _" },
      { key: "address", label: "Its IP address", type: "device", names: false, hint: "For example 192.168.50.5. Give it a fixed address, so that it stays the same" },
      { key: "unsigned", label: "Old device: it cannot sign its questions. Tick this only if its status says so", type: "bool" }],
  },
  routes: {
    title: "static route", fields: [NAME, { key: "destination", label: "Network to reach", hint: "For example 10.20.0.0/16" },
      { key: "gateway", label: "Router that leads there", hint: "Its address in one of your networks, for example 192.168.50.2" }],
  },
  vpn_devices: {
    title: "VPN key", fields: [NAME, { key: "user", label: "User", type: "select", optional: true, options: () => [["", "No user"], ...draft.vpn_users.map((u) => [u.name, u.name])] },
      { key: "address", label: "Address inside the VPN" }, { key: "public_key", label: "Public key", hint: "From the WireGuard app on the device. The private key stays there. With another app, it marks the certificate and stays as it is" }],
    make(item, old) { if (!old || !(old.openvpn || old.ike)) return;
      for (const key of ["openvpn", "ike", "certificate", "networks", "public_key"]) if (old[key]) item[key] = old[key]; },
  },
  vpn_users: {
    title: "VPN user", fields: [NAME, { key: "groups", label: "User groups", type: "multi", options: () => draft.vpn_groups.map((g) => g.name), none: "None yet. Add one under User groups" }, { key: "enabled", label: "The user may connect", type: "bool", initial: true }],
  },
  vpn_groups: {
    title: "VPN user group", fields: [{ ...NAME, hint: "Of your choice, for example family or contractors. Letters, digits, - and _" },
      { key: "networks", label: "Networks they reach", type: "networks" },
      { key: "devices", label: "Single devices they reach", type: "devices", macs: false, hint: "Only these, for example a server. Not needed for the networks that you ticked" },
      { key: "services", label: "Only these services", type: "multi", options: () => draft.services.map((s) => s.name), hint: "For the networks and devices above. None ticked means any" },
      { key: "internet", label: "They use the internet through this firewall", type: "bool" }],
  },
  vpn_sites: {
    title: "site", fields: [{ ...NAME, hint: "Where it is, for example office or cabin. Letters, digits, - and _" },
      { key: "networks", label: "Networks there", type: "words", hint: "With their size, for example 192.168.70.0/24. They must differ from the networks here" },
      { key: "ours", label: "Our networks it is connected with", type: "networks", cable: true },
      { key: "start", label: "Who may start connections", type: "select", options: () => Object.entries(SITE_START) },
      { key: "services", label: "What they may use here", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means everything" },
      { key: "endpoint", label: "Internet address of the other side", optional: true, hint: "With its port, for example 203.0.113.7:51820. Leave it empty if it has no address that you can reach. Then it calls this firewall" },
      { key: "public_key", label: "Its public key", optional: true, hint: "From the page VPN of the other firewall. Leave it empty, and this firewall makes the key and a WireGuard file for the router there" },
      { key: "enabled", label: "Connected", type: "bool", initial: true }],
    make: (item, old) => makeSite(item, old),
  },
  ipsec_sites: {
    title: "site with IPsec", fields: [{ ...NAME, hint: "Where it is, for example office or cabin. Letters, digits, - and _" },
      { key: "endpoint", label: "Internet address of the other side", optional: true, hint: "Its address or name, for example 203.0.113.7. Leave it empty if it has none that you can reach. Then it calls this firewall" },
      { key: "networks", label: "Networks there", type: "words", hint: "With their size, for example 192.168.70.0/24. Enter exactly the same ones there" },
      { key: "ours", label: "Our networks it is connected with", type: "networks", cable: true },
      { key: "secret", label: "Shared key", type: "secret", least: 16, hint: "The same on both sides, at least 16 characters. Leave it empty, and this firewall makes a good one and shows it once" },
      { key: "version", label: "IKE version", type: "select", options: () => [[2, "2, for everything of the last ten years"], [1, "1, for old devices"]] },
      { key: "start", label: "Who may start connections", type: "select", options: () => Object.entries(SITE_START) },
      { key: "services", label: "What they may use here", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means everything" },
      { key: "our_id", label: "Our name (local ID)", hint: "Only if the other side wants a certain one. Empty means our address" },
      { key: "their_id", label: "Name of the other side (remote ID)", hint: "Empty means its address from above. If that device is behind another router, enter its own ID" },
      { key: "enabled", label: "Connected", type: "bool", initial: true }],
    make: (item, old) => makeIpsec(item, old),
  },
  openvpn_sites: {
    title: "site with OpenVPN", fields: [{ ...NAME, hint: "Where it is, for example office or cabin. Letters, digits, - and _" },
      { key: "networks", label: "Networks there", type: "words", hint: "With their size, for example 192.168.70.0/24" },
      { key: "ours", label: "Our networks it is connected with", type: "networks", cable: true },
      { key: "start", label: "Who may start connections", type: "select", options: () => Object.entries(SITE_START) },
      { key: "services", label: "What they may use here", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means everything" },
      { key: "enabled", label: "Connected", type: "bool", initial: true }],
    make(item, old) { Object.assign(item, old ? { profile: old.profile, server: old.server } : siteFile); },
  },
  addresses: { title: "address", fields: [NAME, { key: "value", label: "Address", type: "device", names: false, hint: "10.1.0.5, 10.1.0.0/24, 10.1.0.5-10.1.0.20, or a hardware (MAC) address" }] },
  address_groups: { title: "group", fields: [NAME, { key: "members", label: "Members", type: "devices", groups: false, hint: "Tick devices in the list, or type an address, a network or a range" }] },
  services: {
    title: "service", fields: [NAME,
      { key: "protocol", label: "Protocol", type: "select", options: () => [["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP (ping)"]] },
      { key: "ports", label: "Ports", type: "ports", hint: "For example 80, 443, 8000-8010. Leave empty for ICMP" }],
  },
};

const DAYS = { mon: "Monday", tue: "Tuesday", wed: "Wednesday", thu: "Thursday", fri: "Friday", sat: "Saturday", sun: "Sunday" };
function shownSchedule(schedule) {
  if (!schedule) return "Always";
  const days = Object.keys(DAYS).filter((day) => schedule.days.includes(day)).join(" ");
  const named = { "mon tue wed thu fri sat sun": "Every day", "mon tue wed thu fri": "Monday to Friday", "sat sun": "Weekend" }[days] || days.split(" ").map((day) => DAYS[day].slice(0, 3)).join(", ");
  return `${named}, ${schedule.from} to ${schedule.to}${schedule.to <= schedule.from ? " the next day" : ""}`;
}

function scheduleControl(spec, value) {
  const times = h("div", { className: "stack", hidden: !value },
    h("fieldset", {}, h("legend", {}, "Starts on"), h("div", { className: "choices" }, Object.entries(DAYS).map(([day, name]) => h("label", { className: "check" },
      h("input", { type: "checkbox", name: "schedule-days", value: day, checked: value ? value.days.includes(day) : true }), name)))),
    h("div", { className: "filters" }, field("From", input("schedule-from", { type: "time", value: value ? value.from : "21:00" })), field("To", input("schedule-to", { type: "time", value: value ? value.to : "07:00" }))),
    h("p", { className: "hint" }, `If it ends before it starts, it ends on the next day. The firewall's clock says ${live.clock}. When a block starts, open connections end too.`));
  return [field(spec.label, h("select", { name: "schedule", onchange: (e) => { times.hidden = !e.target.value; } }, h("option", { value: "" }, "Always"), h("option", { value: "times", selected: Boolean(value) }, "Only at set times"))), times];
}

// Friction Mode for everything, or only for some apps and sites.
function scopeControl(spec, item) {
  const apps = item.apps || [], sites = item.sites || [], some = apps.length + sites.length > 0;
  const chosen = h("div", { className: "stack", hidden: !some },
    h("fieldset", {}, h("legend", {}, "While the device uses"), h("div", { className: "choices" }, BLOCKABLE.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: "apps", value: name, checked: apps.includes(name) }), name)))),
    field("Other sites", input("sites", { value: sites.join(", ") }), "With everything under them, separated by commas. For example roblox.com, 9gag.com"),
    h("p", { className: "hint" }, "Everything else on the device keeps working. For YouTube, the videos stop and the pages stay, because the pages share servers with Google. A site that shares its servers with others can slow those down too. It starts when the app next looks up its servers, which can take a few minutes."));
  return [field(spec.label, h("select", { name: "scope", onchange: (e) => { chosen.hidden = !e.target.value; } }, h("option", { value: "" }, "Everything on the device"), h("option", { value: "some", selected: some }, "Only when it uses chosen apps or sites"))), chosen];
}

// Before version 1.2 it was for one address.
const slowDevices = (d) => d.devices || [d.address];
const slowSites = (d) => [...(d.apps || []), ...(d.sites || [])];

function control(spec, value, item = {}) {
  if (spec.type === "scope") return scopeControl(spec, item);
  if (spec.type === "sites") return null;
  if (spec.type === "networks") return h("fieldset", {}, h("legend", {}, spec.label), h("div", { className: "choices" }, Object.keys(draft.interfaces).filter((name) => (spec.wan || draft.interfaces[name] !== "WAN") && !(spec.cable && name === VPN)).sort()
    .map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: spec.key, value: name, checked: (value || []).includes(name) }), networkName(name)))), spec.hint && h("span", { className: "hint" }, spec.hint));
  if (spec.type === "devices" && item.address) value = slowDevices(item);
  if (spec.type === "schedule") return scheduleControl(spec, value);
  if (spec.type === "bool") return h("label", { className: "check" }, h("input", { type: "checkbox", name: spec.key, checked: value ?? spec.initial ?? false }), spec.label);
  if (spec.type === "multi") {
    const options = spec.options();
    return h("fieldset", {}, h("legend", {}, spec.label), h("div", { className: "choices" }, options.length
      ? options.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: spec.key, value: name, checked: (value || spec.preset || []).includes(name) }), spec.names ? spec.names[name] : name))
      : h("span", { className: "hint" }, spec.none || "Nothing to choose yet. Add some on the Objects page")), spec.hint && h("span", { className: "hint" }, spec.hint));
  }
  if (spec.type === "device") return h("label", { className: "field" }, spec.label, deviceBox(spec.key, value ?? "", spec.by, spec.names === false ? { groups: false, names: false } : { names: false }), spec.hint && h("span", { className: "hint" }, spec.hint));
  if (spec.type === "devices") return h("div", { className: "field" }, h("span", { className: "soft" }, spec.label), devicePicker(spec.key, value || [], { macs: spec.macs !== false, ips: spec.ips !== false, groups: spec.groups !== false, lists: spec.lists === true, label: spec.label }), spec.hint && h("span", { className: "hint" }, spec.hint));
  if (spec.type === "select") return field(spec.label, h("select", { name: spec.key }, spec.options().map(([key, text]) => h("option", { value: key, selected: key === value }, text))));
  if (spec.type === "secret") return field(spec.label, input(spec.key, { type: "password", autocomplete: "new-password", placeholder: value ? "Saved. Type here only to change it" : "" }), spec.hint);
  if (spec.offers) {
    const box = input(spec.key, { value: value ?? "", ariaLabel: spec.label });
    return h("div", { className: "field" }, h("span", { className: "soft" }, spec.label), suggest(box, () => Object.entries(spec.offers).map(([key, title]) => ({ key, title, note: key, kind: "" })), (entry) => { box.value = entry.key; }), spec.hint && h("span", { className: "hint" }, spec.hint));
  }
  return field(spec.label, input(spec.key, { value: Array.isArray(value) ? value.join(", ") : value ?? spec.initial ?? "" }), spec.hint);
}

function read(spec, data) {
  if (spec.type === "scope") {
    if (data.get("scope") && !data.getAll("apps").length && !data.get("sites").trim()) throw new Error("Choose at least one app or site, or choose “Everything on the device”.");
    return data.get("scope") && data.has("apps") ? data.getAll("apps") : undefined;
  }
  if (spec.type === "sites") return data.get("scope") && data.get("sites").trim() ? data.get("sites").split(/[\s,]+/).filter(Boolean) : undefined;
  if (spec.type === "schedule") return data.get("schedule") ? { days: data.getAll("schedule-days"), from: data.get("schedule-from"), to: data.get("schedule-to") } : undefined;
  if (spec.type === "bool") return data.has(spec.key);
  if (spec.type === "multi") return data.getAll(spec.key);
  if (spec.type === "networks") return data.has(spec.key) ? data.getAll(spec.key) : undefined;
  if (spec.type === "devices") return pickedDevices(data, spec.key);
  const text = data.get(spec.key).trim();
  if (spec.optional && !text) return undefined;
  if (spec.type === "ports") return ports(text);
  if (spec.type === "words") return text.split(/[\s,]+/).filter(Boolean);
  if (spec.type === "decimal") return /^[0-9]+([.,][0-9]+)?$/.test(text) ? Number(text.replace(",", ".")) : text;
  return spec.type === "number" ? numberOr(text) : text;
}

function edit(kind, index = null, preset = {}, then = null) {
  const { title, fields } = KINDS[kind], old = index === null ? null : draft[kind][index];
  // Some fields are only for one choice in another field. Those that are hidden are switched off, so the form leaves them out.
  const some = fields.filter((spec) => spec.only).map((spec) => [spec, h("div", { className: "stack" }, control(spec, (old || preset)[spec.key], old || preset))]);
  const counts = (spec, chosen) => !spec.only || Object.entries(spec.only).every(([key, values]) => values.includes(chosen(key)));
  const show = (chosen) => some.forEach(([spec, box]) => { box.hidden = !counts(spec, chosen); box.querySelectorAll("input, select").forEach((node) => { node.disabled = box.hidden; }); });
  dialog(`${old ? "Edit" : "Add"} ${title}`, (close) => {
    const body = form(fields.map((spec) => spec.only ? some.find(([other]) => other === spec)[1] : control(spec, (old || preset)[spec.key], old || preset)), "Save to draft", async (data) => {
    const item = {};
    for (const spec of fields) {
      if (!counts(spec, (key) => data.get(key))) continue;
      if (spec.type === "secret") {
        const text = data.get(spec.key).trim();
        if (text && spec.least && text.length < spec.least) throw new Error(`${spec.label}: use at least ${spec.least} characters.`);
        const secret = text ? (await call("/api/secret", { value: text })).secret : old && old.kind === item.kind && old.provider === item.provider && old.secret;
        if (secret) item.secret = secret;
        continue;
      }
      const value = read(spec, data);
      if (value !== undefined) item[spec.key] = value;
    }
    refuseTwice(kind, item, old);
    const show = KINDS[kind].make && await KINDS[kind].make(item, old);
    const before = clone(draft);
    if (old) {
      draft[kind][index] = item;
      if (old.name !== item.name) rename(kind, old.name, item.name);
      if (kind === "vlans") moveVlan(vlanPort(old), vlanPort(item));
    } else if (kind === "rules" && item.action !== "allow") draft.rules.unshift(item);  // below a rule that allows more, it would do nothing
    else draft[kind].push(item);
    // The firewall itself checks the draft, so the page cannot disagree with it.
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
    if (show) show();
    if (then) then(item);
    }, close);
    if (some.length) {
      const follow = () => show((key) => { const node = body.querySelector(`select[name="${key}"]`); return node && node.value; });
      body.addEventListener("change", follow);
      follow();
    }
    return body;
  });
}

function table(kind, columns, empty, ordered = false, editable = true) {
  const items = draft[kind];
  if (!items.length) return h("p", { className: "soft" }, empty);
  const move = (index, by) => { draft[kind].splice(index + by, 0, draft[kind].splice(index, 1)[0]); save(); };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map(([title]) => h("th", {}, title)), h("th", {}))),
    h("tbody", {}, items.map((item, index) => h("tr", { className: item.enabled === false ? "off" : "", "data-at": `${kind}:${item.name}` },
      columns.map(([, show]) => h("td", {}, show(item))),
      h("td", { className: "tools" },
        ordered && button("Up", () => move(index, -1), "plain", { disabled: index === 0, ariaLabel: `Move ${item.name} up` }),
        ordered && button("Down", () => move(index, 1), "plain", { disabled: index === items.length - 1, ariaLabel: `Move ${item.name} down` }),
        kind === "address_groups" && button("Template", () => chooseTemplate(item.name), "plain", { ariaLabel: `Network template of the group ${item.name}` }),
        editable && button("Edit", () => edit(kind, index), "plain", { ariaLabel: `Edit ${item.name}` }),
        button("Delete", () => remove(kind, index), "plain danger", { ariaLabel: `Delete ${item.name}` })))))));
}

/* ---------- addresses of the network ports ---------- */

const MODES = { "": "Set in the system", dhcp: "Automatic (DHCP)", static: "Fixed address", pppoe: "With a user name (PPPoE)" };
const planned = (config, name) => config.interface_addresses[name];

function showAddress(name) {
  const found = live.interfaces.find((i) => i.name === name), plan = planned(draft, name), mode = plan ? plan.mode : "";
  const waits = !same(plan, planned(active(), name));
  const now = waits ? (mode === "static" ? plan.address : "") : words(found && found.addresses, "None");
  const line = !waits && found && found.pppoe;
  return [now, now && h("br", {}), h("small", {}, MODES[mode] + (waits ? ", not applied yet" : "")), line && line.state !== "connected" && [h("br", {}), h("small", { className: "deny" }, line.problem || "Signing in…")], line && line.state === "connected" && line.problem && [h("br", {}), h("small", { className: "deny" }, line.problem)]];
}

function editAddress(name) {
  const plan = planned(draft, name) || {}, found = live.interfaces.find((i) => i.name === name), wan = draft.interfaces[name] === "WAN";
  dialog(`Address of ${name}`, (close) => {
    const fixed = h("div", { className: "stack" },
      field("Address and network size", input("address", { value: plan.address || (found && found.addresses[0]) || "" }), "For example 192.168.50.1/24. Every port needs its own network"),
      wan && field("Gateway", input("gateway", { value: plan.gateway || "" }), "The router on the internet side. Your provider or router tells you"),
      wan && field("DNS servers", input("dns", { value: (plan.dns || []).join(", ") }), "For example 1.1.1.1, 9.9.9.9"));
    const signIn = h("div", { className: "stack" },
      field("User name", input("user", { value: plan.user || "" }), "From your internet provider"),
      field("Password", input("secret", { type: "password", autocomplete: "new-password", placeholder: plan.secret ? "Saved. Type here only to change it" : "" })),
      h("details", {}, h("summary", {}, "More"), h("div", { className: "stack more" }, field("Name of the service", input("service", { value: plan.service || "" }), "Only if your provider asks for one"),
        h("p", { className: "hint" }, "If your provider needs a VLAN number, first add a VLAN with this number on this port, in the zone WAN, and set the user name there."))));
    const show = (mode) => { fixed.hidden = mode !== "static"; signIn.hidden = mode !== "pppoe"; };
    show(plan.mode || "");
    return form([
      field("How the port gets its address", h("select", { name: "mode", onchange: (e) => show(e.target.value) },
        Object.entries(MODES).filter(([key]) => wan || key !== "pppoe").map(([key, text]) => h("option", { value: key, selected: key === (plan.mode || "") }, text))),
      "“Set in the system” keeps what Ubuntu or Debian says"),
      fixed, signIn,
    ], "Save to draft", async (data) => {
      const secret = data.get("mode") !== "pppoe" ? null : data.get("secret") ? (await call("/api/secret", { value: data.get("secret") })).secret : plan.secret;
      const before = clone(draft), mode = data.get("mode"), text = (key) => (data.get(key) || "").trim();
      if (mode !== "static") networkOff("ipv6", name);
      if (!mode && draft.ipv6 && draft.ipv6.port === name) draft.ipv6 = null;
      if (!mode) delete draft.interface_addresses[name];
      else if (mode === "dhcp") draft.interface_addresses[name] = { mode };
      else if (mode === "pppoe") draft.interface_addresses[name] = { mode, user: text("user"), ...(secret && { secret }), ...(text("service") && { service: text("service") }) };
      else {
        const servers = text("dns").split(",").map((s) => s.trim()).filter(Boolean);
        draft.interface_addresses[name] = { mode, address: text("address"), ...(text("gateway") && { gateway: text("gateway") }), ...(servers.length && { dns: servers }) };
      }
      sharePorts();
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
      if (mode === "static" && draft.interfaces[name] !== "WAN") warnPublic(text("address"));
    }, close);
  });
}

// Networks at home and at work use addresses that nobody on the internet has. Others work too, but hide real sites.
const privateNet = (text) => /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/.test(text);
const warnPublic = (text) => { if (text && !privateNet(text)) toast(`${text} belongs to the public internet. Sites with such addresses do not open any more. Better use one that starts with 192.168. or 10.`); };

// Everything that a new VLAN needs, in one form. Each part can be changed later in its own place.
function addVlan() {
  const tagged = new Set(draft.vlans.map(vlanPort)), wan = (port) => draft.interfaces[port] === "WAN";
  const choices = Object.keys(draft.interface_addresses).filter((port) => !tagged.has(port)).sort((a, b) => wan(a) - wan(b) || a.localeCompare(b));
  const used = new Set([...Object.values(draft.interface_addresses).map((plan) => plan.address || ""), ...live.interfaces.flatMap((i) => i.addresses)].map((text) => text.split(".").slice(0, 3).join(".")));
  const networkFor = (id) => {
    const numbers = [...(id >= 1 && id <= 254 ? [id] : []), ...Array.from({ length: 245 }, (_, n) => n + 10)];
    const free = numbers.find((n) => !used.has(`192.168.${n}`));
    return free ? `192.168.${free}.1/24` : "";
  };
  const address = input("address"), from = input("from"), to = input("to");
  // The suggestions follow the number and the address, until somebody types something else.
  const typed = new Set();
  for (const box of [address, from, to]) box.addEventListener("input", () => typed.add(box));
  const suggest = (box, value) => { if (!typed.has(box)) box.value = value; };
  const suggestRange = () => {
    const base = /^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+\/24$/.exec(address.value.trim());
    suggest(from, base ? `${base[1]}.100` : "");
    suggest(to, base ? `${base[1]}.199` : "");
  };
  address.addEventListener("input", suggestRange);
  // What is on for the port is suggested for its VLAN too, otherwise its devices would be missing there.
  const extras = Object.entries({ dns_filter: "Ad blocking, as on the page Ad blocking", activity: "Record activity: the sites and data of each device" }).filter(([key]) => draft[key] && draft[key].networks.length)
    .map(([key, text]) => [key, input(key, { type: "checkbox" }), text]);
  const follow = (port) => { for (const [key, box] of extras) box.checked = draft[key].networks.includes(port); };
  follow(choices[0]);
  const range = h("div", { className: "stack" }, field("First address to give out", from), field("Last address to give out", to), extras.map(([, box, text]) => h("label", { className: "check" }, box, text)));
  const inside = h("div", { className: "stack" }, field("Address of the firewall in this VLAN", address, "Every VLAN needs its own network. The suggestion is free"),
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "dhcp", checked: true, onchange: (e) => { range.hidden = !e.target.checked; } }), "Give devices an address and answer name lookups (DHCP and DNS)"),
    range);
  dialog("Add VLAN", (close) => form([
    field("Name", input("name"), "For example guests or cameras"),
    field("VLAN number", input("id", { inputMode: "numeric", oninput: (e) => { suggest(address, networkFor(Number(e.target.value))); suggestRange(); } }), "1 to 4094. Afterwards you choose its devices here, or your switch or WiFi uses the same number"),
    field("On port", h("select", { name: "port", onchange: (e) => follow(e.target.value) }, choices.map((port) => h("option", { value: port }, draft.interfaces[port] ? `${port} (${draft.interfaces[port]})` : port)))),
    field("Zone", h("select", { name: "zone", onchange: (e) => { inside.hidden = e.target.value === "WAN"; } }, ["LAN", "DMZ", "MGMT", "WAN"].map((zone) => h("option", { value: zone }, `${zone}: ${zone === "WAN" ? "for a provider that uses a VLAN number" : ZONE_HELP[zone]}`))), "The rules of this zone count for the VLAN"),
    inside,
  ], "Save to draft", async (data) => {
    const text = (key) => data.get(key).trim(), item = { name: text("name"), port: text("port"), id: numberOr(text("id")) }, name = vlanPort(item);
    refuseTwice("vlans", item, null);
    if (draft.interfaces[name] || planned(draft, name)) throw new Error(`${name} is already in use. Choose another VLAN number.`);
    const before = clone(draft);
    draft.vlans.push(item);
    draft.interfaces[name] = text("zone");
    const wan = text("zone") === "WAN";
    draft.interface_addresses[name] = wan ? { mode: "dhcp" } : { mode: "static", address: text("address") };
    if (data.has("dhcp") && !wan) {
      draft.network_services[name] = { dhcp: { from: text("from"), to: text("to") } };
      for (const [key] of extras) if (data.has(key)) draft[key] = { ...draft[key], networks: [...draft[key].networks, name].sort() };
    }
    sharePorts();
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
    if (wan) editAddress(name);
    else warnPublic(text("address"));
  }, close));
}

/* ---------- DHCP and DNS ---------- */

const serviceText = (s) => !s ? "Off" : s.dhcp ? `DNS, and addresses ${s.dhcp.from} to ${s.dhcp.to}` : "DNS only";

function showService(name) {
  const plan = draft.network_services[name];
  return [serviceText(plan), !same(plan, active().network_services[name]) && [h("br", {}), h("small", {}, "not applied yet")]];
}

function editService(name) {
  const old = draft.network_services[name], address = planned(draft, name).address;
  // A useful suggestion for the usual network size; others are typed in.
  const base = address.endsWith("/24") && address.replace(/\.[0-9]+\/24$/, "");
  const suggest = (key, end) => (old && old.dhcp && old.dhcp[key]) || (base ? `${base}.${end}` : "");
  dialog(`DHCP and DNS on ${name}`, (close) => {
    const range = h("div", { className: "stack" },
      field("First address to give out", input("from", { value: suggest("from", 100) })),
      field("Last address to give out", input("to", { value: suggest("to", 199) }), "Leave addresses outside this range for devices you set up by hand"),
      h("p", { className: "notice" }, "Only one device in a network may give out addresses. If a router or another server does it on this network, turn it off there first."));
    const show = (mode) => { range.hidden = mode !== "dhcp"; }, mode = !old ? "" : old.dhcp ? "dhcp" : "dns";
    show(mode);
    return form([
      field("What the firewall does for this network", h("select", { name: "mode", onchange: (e) => show(e.target.value) },
        [["", "Nothing"], ["dns", "DNS: answer name lookups"], ["dhcp", "DNS, and give devices an address (DHCP)"]].map(([key, text]) => h("option", { value: key, selected: key === mode }, text)))),
      range,
    ], "Save to draft", async (data) => {
      const before = clone(draft), text = (key) => data.get(key).trim();
      const saved = data.get("mode") === "dhcp" ? [] : draft.reservations.filter((r) => isInside(r.address, address));
      const work = (notes = []) => {
        if (saved.length) notes.push(`${saved.length === 1 ? "The fixed address" : "The fixed addresses"} of ${saved.map((r) => r.name).join(", ")} ${saved.length === 1 ? "is" : "are"} deleted, because only DHCP can give them.`);
        draft.reservations = draft.reservations.filter((r) => !saved.some((other) => other.name === r.name));
        if (data.get("mode")) { draft.network_services[name] = {}; return; }
        delete draft.network_services[name];
        networkOff("dns_filter", name);
        if (draft.ipv6 && draft.ipv6.nat64) draft.ipv6 = { ...draft.ipv6, nat64: draft.ipv6.nat64.filter((other) => other !== name) };
        for (const key of ["activity", "time_server", "mdns", "guest_portal"]) networkOff(key, name);
        for (const key of ["time_server", "mdns", "guest_portal", "flow_export"]) if (draft[key] && !draft[key].networks.length) draft[key] = null;
      };
      if (saved.length) { close(); return askRemoval(`Turn DHCP off on ${networkName(name)}?`, "Turn it off", work); }
      if (!data.get("mode")) work();
      else draft.network_services[name] = data.get("mode") === "dhcp" ? { dhcp: { from: text("from"), to: text("to") } } : {};
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
    }, close);
  });
}

function leaseTable() {
  // Not those of a network that is gone.
  const shown = leases.filter((d) => Object.entries(active().network_services).some(([name, plan]) => plan.dhcp && covers((planned(active(), name) || {}).address || "", d.address, "")));
  if (!shown.length) return h("p", { className: "soft" }, "No device has an address from the firewall yet.");
  const taken = (d) => draft.reservations.some((r) => r.mac.toLowerCase().replaceAll("-", ":") === d.mac || r.address === d.address);
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Name", "Address", "Hardware address", "Valid until", ""].map((t) => h("th", {}, t)))),
    h("tbody", {}, shown.map((d) => h("tr", {}, h("td", {}, d.name || "Unknown"), h("td", {}, d.address), h("td", {}, d.mac), h("td", {}, new Date(d.expires * 1000).toLocaleString()),
      h("td", { className: "tools" }, taken(d) ? "Fixed" : button("Always this address", () => edit("reservations", null, { name: d.name || `device-${d.address.split(".")[3]}`, mac: d.mac, address: d.address }), "plain", { ariaLabel: `Always give ${d.address} to this device` })))))));
}

// If the change gives the port behind this page another address, say where the page moves to.
function movesTo(config) {
  const mine = live.interfaces.find((i) => i.addresses.some((a) => a.split("/")[0] === location.hostname));
  if (!mine || same(planned(config, mine.name), planned(active(), mine.name))) return null;
  const plan = planned(config, mine.name), address = plan && plan.mode === "static" && plan.address.split("/")[0];
  const shared = config.pair && (config.pair.addresses || {})[mine.name];
  return address === location.hostname || shared && shared.shared === location.hostname ? null : { port: mine.name, address: address || null };
}
const newPage = (address) => `https://${address}${location.port && ":" + location.port}/`;

/* ---------- countries ---------- */

const ALL_COUNTRIES = ("AD AE AF AG AI AL AM AO AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CD CF CG CH CI CK CL CM CN CO CR CU CV CW CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET "
  + "FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ "
  + "NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW").split(" ");
const countryNames = new Intl.DisplayNames(undefined, { type: "region" });
const countryName = (code) => { try { return countryNames.of(code); } catch { return code; } };

/* ---------- ad blocking ---------- */

const LISTS = {
  ads: ["Ads and trackers", "Rarely breaks a site"], ads_strict: ["More ads and trackers", "Can break some sites and apps"],
  threats: ["Dangerous sites", "Malware, phishing and scams"], adult: ["Adult sites"], gambling: ["Gambling"], social: ["Social networks", "Facebook, Instagram, TikTok and others stop working"],
};
const SAFE = { search: ["Safe search", "Google, Bing, DuckDuckGo and Brave Search leave out adult results. Other search engines are not covered"],
  youtube: ["YouTube Restricted Mode", "Hides videos that are not for children, and all comments"] };
const SECURE_DNS = { cloudflare: "Cloudflare", quad9: "Quad9, also blocks known dangerous sites", google: "Google" };
const BLOCKABLE = ["YouTube", "Netflix", "Disney+", "Prime Video", "Twitch", "Spotify", "Facebook", "Instagram", "WhatsApp", "TikTok", "Snapchat", "X", "Reddit", "Discord", "Telegram", "Steam", "Xbox", "PlayStation", "ChatGPT"];
const dnsFilter = (config = draft) => ({ networks: [], lists: ["ads"], allow: [], block: [], apps: [], skip: [], allow_for: [], safe: [], ...config.dns_filter });
const setFilter = (changes) => { draft.dns_filter = { ...dnsFilter(), ...changes }; save(); };
const toggled = (list, item, on) => on ? [...list, item] : list.filter((other) => other !== item);
// A control stays on the page while it looks the same, so what it does must start from the draft of that moment.
const toggleFilter = (key, name, on) => setFilter({ [key]: toggled(dnsFilter()[key], name, on) });

// Takes a network out of the ad filter or the activity, and says if it was in there.
function networkOff(key, name) {
  const on = Boolean(draft[key]) && draft[key].networks.includes(name);
  if (on) draft[key] = { ...draft[key], networks: draft[key].networks.filter((other) => other !== name), ...(draft[key].openings && { openings: draft[key].openings.filter((o) => o.network !== name) }), ...(draft[key].nat64 && { nat64: draft[key].nat64.filter((other) => other !== name) }) };
  return on;
}

// A list of names or addresses as one text field. The firewall checks it at once.
function listField(key, label, hint) {
  const problem = h("p", { className: "error", role: "alert" });
  return h("div", {}, field(label, input(key, { value: dnsFilter()[key].join(", "), onchange: async (e) => {
    const changes = { [key]: e.target.value.split(/[\s,]+/).filter(Boolean) };
    if (key === "block") {  // blocking a site now ends its exception for every device
      const typed = changes.block.filter((name) => !dnsFilter().block.includes(name));
      changes.allow = dnsFilter().allow.filter((name) => !typed.includes(name));
    }
    try {
      await call("/api/preview", { config: { ...draft, dns_filter: { ...dnsFilter(), ...changes } } });
      setFilter(changes);
    } catch (error) { problem.textContent = error.message; }
  } }), hint), problem);
}

const deviceName = (address) => { const found = [...draft.reservations, ...leases].find((d) => d.address === address); return found && found.name ? `${found.name} (${address})` : address; };
const share = (part, all) => all ? `${Math.round(part / all * 100)}%` : "0%";

function listState(name) {
  const state = blocked && blocked.lists[name];
  if (!state) return "";
  if (!state.updated) return state.problem ? `Could not be downloaded: ${state.problem}. The firewall tries again every 15 minutes` : "Downloading now";
  return `Updated ${new Date(state.updated * 1000).toLocaleString()}${state.problem ? `. The last update failed: ${state.problem}` : ""}`;
}

function simpleTable(titles, rows, empty) {
  if (!rows.length) return h("p", { className: "soft" }, empty);
  return h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, titles.map((t) => h("th", {}, t)))),
    h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((cell, n) => h("td", { className: titles[n] ? "" : "tools" }, cell)))))));
}

// Both browsers install extensions of their own store by policy, also on a PC at home.
const BLOCKERS = [["Google\\Chrome", "ddkjiahejlhfcafbddmgiahcphecmpfh", "https://clients2.google.com/service/update2/crx"],
  ["Microsoft\\Edge", "cimighlppcgcoapaliogpjjdehbnofhn", "https://edge.microsoft.com/extensionwebstorebase/v1/crx"]];
function browserFile(install) {
  const key = (browser, rest, off = "") => `[${off}HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\${browser}\\${rest}]`;
  const lines = BLOCKERS.flatMap(([browser, id, url]) => install
    ? [key(browser, `ExtensionSettings\\${id}`), '"installation_mode"="normal_installed"', `"update_url"="${url}"`, "",
      key(browser, `3rdparty\\extensions\\${id}\\policy`), '"defaultFiltering"="optimal"', '"disableFirstRunPage"=dword:00000001', ""]
    : [key(browser, `ExtensionSettings\\${id}`, "-"), "", key(browser, `3rdparty\\extensions\\${id}`, "-"), ""]);
  saveFile(new Blob([["Windows Registry Editor Version 5.00", "", ...lines].join("\r\n")], { type: "text/plain" }), install ? "block-ads-in-browser.reg" : "remove-ad-blocker.reg");
}

/* ---------- VPN ---------- */

const vpnOn = () => Boolean(draft.vpn && draft.vpn.enabled !== false);
const zoneOf = (iface) => iface === VPN || iface === OPENVPN || iface === IKE || iface === "ipsec0" || (iface || "").startsWith(OPENVPN_SITE) ? "VPN" : draft.interfaces[iface];
const toNumber = (ip) => ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
const toAddress = (n) => [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join(".");

function freeVpnAddress(network = draft.vpn.address) {
  const [own, bits] = network.split("/"), size = 2 ** (32 - bits), base = Math.floor(toNumber(own) / size) * size;
  const taken = [own, ...[...draft.vpn_devices, ...draft.vpn_sites].map((d) => d.address)];
  for (let n = base + 1; n < base + size - 1; n += 1) if (!taken.includes(toAddress(n))) return toAddress(n);
  return "";
}

// The internet address the firewall has now, when the VPN still names an older one of the same network.
function movedTo(config = draft) {
  const old = config.vpn.endpoint;
  if (!/^[0-9.]+$/.test(old)) return "";
  const now = live.interfaces.filter((i) => draft.interfaces[i.name] === "WAN").flatMap((i) => i.addresses).map((a) => a.split("/"));
  const near = now.find(([ip, bits]) => Math.floor(toNumber(ip) / 2 ** (32 - bits)) === Math.floor(toNumber(old) / 2 ** (32 - bits)));
  return near && !now.some(([ip]) => ip === old) ? near[0] : "";
}

function editVpn() {
  const old = draft.vpn || {}, wan = live.interfaces.find((i) => draft.interfaces[i.name] === "WAN" && i.addresses.length);
  dialog("VPN settings", (close) => form([
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "enabled", checked: old.enabled !== false }), "The VPN is on"),
    field("Internet address or name of this firewall", input("endpoint", { value: old.endpoint || (wan ? wan.addresses[0].split("/")[0] : "") }),
      "Your devices connect to it. If another router is in front of the firewall, enter the address of that router, and forward the port below from there"),
    field("UDP port", input("port", { value: old.port || 51820 })),
    field("Address of the firewall inside the VPN", input("address", { value: old.address || "10.8.0.1/24" }), "A network that you use nowhere else, also not at the places you connect from"),
    !draft.vpn && h("p", { className: "notice" }, "This alone does not let anyone in yet. After you save, this page shows the next steps: make a user group, add a user, and apply."),
  ], "Save to draft", async (data) => {
    const before = clone(draft), isNew = !draft.vpn;
    draft.vpn = { enabled: data.has("enabled"), address: data.get("address").trim(), port: numberOr(data.get("port")), endpoint: data.get("endpoint").trim() };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
    if (isNew && vpnOn()) { goTo("VPN", "Next steps"); toast("The VPN is in your draft. Follow the next steps to make it work."); }
  }, close));
}

const amount = (bytes) => bytes < 1e6 ? `${Math.round(bytes / 1e3)}\u00a0KB` : bytes < 1e9 ? `${(bytes / 1e6).toFixed(1)}\u00a0MB` : `${(bytes / 1e9).toFixed(1)}\u00a0GB`;
function lastSeen(device) {
  const found = vpn.devices.find((d) => d.public_key === device.public_key);
  if (!found) return vpnOn() ? "Not applied yet" : "";
  return !found.seen ? "Never" : isConnected(device) ? h("span", { className: "allow" }, "Connected") : new Date(found.seen * 1000).toLocaleString();
}
function vpnData(device) {
  const found = vpn.devices.find((d) => d.public_key === device.public_key);
  return found ? `${amount(found.sent)} down, ${amount(found.received)} up` : "";
}

const part = (title, note, add, ...content) => h("section", { "data-at": title }, h("div", { className: "head" }, h("h2", {}, title), add), note && h("p", { className: "soft" }, note), ...content);

/* ---------- pages ---------- */

const interfacesIn = (z) => z === "VPN" ? (vpnOn() ? [VPN] : []) : Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === z);

function crossing(from, to) {
  // The VPN is one interface, but its devices reach each other only through the firewall.
  if (from === to && from !== "VPN" && interfacesIn(from).length < 2) return h("span", { className: "none" }, "Same zone");
  if (!interfacesIn(from).length || !interfacesIn(to).length) return h("span", { className: "none" }, "Not connected");
  const allowed = draft.rules.filter((r) => r.enabled !== false && r.action === "allow" && inZone(r.src_zone, from) && inZone(r.dst_zone, to)).length;
  const guests = to === "WAN" ? draft.guest_networks.filter((g) => g.zone === from).length : 0;
  const forwards = from === "WAN" ? draft.port_forwards.filter((f) => f.to_zone === to).length : 0;
  const text = [allowed && `${allowed} allow ${allowed > 1 ? "rules" : "rule"}`, forwards && `${forwards} port ${forwards > 1 ? "forwards" : "forward"}`,
    guests && `${guests} guest ${guests > 1 ? "networks" : "network"}`].filter(Boolean).join(", ");
  return button(text || "Blocked", () => text ? go(allowed ? "Rules" : forwards ? "NAT" : "Templates") : edit("rules", null, { src_zone: from, dst_zone: to }),
    text ? "open" : "", { ariaLabel: `${from} to ${to}: ${text || "blocked. Add a rule"}` });
}

const countryCredit = () => h("p", { className: "soft" }, h("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener" }, "IP Geolocation by DB-IP"), ", used under the license CC BY 4.0.");
const REASONS = { "*default": "No rule allows it", "*isolated": "Isolated device", "*country": "Blocked country", "*decoy": "Decoy address", "*guest": "Guest network", "*dns": "A way around the ad filter", "*vpn": "VPN, blocked by a network template" };

// Why something was blocked, and the page and place where that is set. "why" comes from the firewall log or from the DNS filter.
function reasonOf(why, device) {
  const [kind, name] = why.split(/:(.*)/), isolated = draft.isolated_devices.find((d) => covers(d.address, device));
  if (kind === "rule") return [`Rule ${name}`, draft.rules.some((r) => r.name === name) && "Rules", `rules:${name}`];
  if (kind === "app") return [`Blocked app ${name}`, "Ad blocking", `app:${name}`];
  if (kind === "template") return [`Network template ${name}`, "Templates", `network_templates:${name}`];
  if (kind === "list") return [`List “${LISTS[name] ? LISTS[name][0] : "Ways around the filter"}”`, "Ad blocking", LISTS[name] ? `list:${name}` : "What to block"];
  const [page, at] = { own: ["Ad blocking", "Always blocked"], default: ["Rules"], country: ["Countries", "Blocked countries"], dns: ["Ad blocking", "What to block"], decoy: ["Alerts", "Decoy addresses"],
    guest: ["Templates", "Guest: internet only"], vpn: ["Templates", "Network templates"], isolated: ["Templates", isolated ? `isolated_devices:${isolated.name}` : "Isolate a device"] }[kind] || [];
  return [kind === "own" ? "Always blocked site" : REASONS[`*${kind}`] || why, page, at];
}

function reasonLink(why, device) {
  const [text, page, at] = reasonOf(why, device);
  return page && pages().includes(page) ? button(text, () => goTo(page, at), "plain reading", { ariaLabel: `${text}: open where this is set` }) : text;
}
const ruleOf = (t) => t.rule.startsWith("*") ? t.rule.slice(1) : `rule:${t.rule}`;

const place = (address, iface, country) => `${address}${country ? `, ${countryName(country)}` : ""}${zoneOf(iface) ? ` (${zoneOf(iface)})` : iface ? ` (${iface})` : " (this firewall)"}`;
const trafficLine = (t) => [new Date(t.time * 1000).toLocaleString(), t.action === "allow" ? "Allowed" : "Blocked", place(t.source, t.in, t.source_country), t.page ? `${t.destination}${t.destination_country ? `, ${countryName(t.destination_country)}` : ""}` : place(t.destination, t.out, t.destination_country),
  t.protocol + (t.port ? ` ${t.port}` : ""), REASONS[t.rule] || `Rule ${t.rule}`];

function trafficTable(entries, empty, full = false) {
  if (!entries.length) return h("p", { className: "soft" }, empty);
  const canIsolate = (t) => full && ["LAN", "DMZ", "MGMT", "VPN"].includes(zoneOf(t.in)) && !blockedDevice(t.source);
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, [...TRAFFIC_COLUMNS, ...(full ? [""] : [])].map((t) => h("th", {}, t)))),
    h("tbody", {}, entries.map((t) => h("tr", {}, trafficLine(t).map((text, column) => h("td", {}, column === 1 ? h("span", { className: t.action }, text) : column === 5 ? reasonLink(ruleOf(t), t.source) : text)),
      full && h("td", { className: "tools" }, canIsolate(t) && button("Isolate", () => edit("isolated_devices", null, { name: `device-${t.source.replaceAll(".", "-")}`, address: t.source }), "plain danger", { ariaLabel: `Isolate ${t.source}` })))))));
}

/* ---------- backup ---------- */

function saveFile(file, name) {
  const link = h("a", { href: URL.createObjectURL(file), download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

async function download() {
  const problem = document.getElementById("backup-error");
  try {
    saveFile(new Blob([JSON.stringify(await call("/api/backup", {}), null, 2)], { type: "application/json" }), `firewall-backup-${new Date().toISOString().slice(0, 10)}.json`);
  } catch (error) { problem.textContent = error.message; }
}

async function openBackup(chosen) {
  const problem = document.getElementById("restore-error");
  problem.textContent = "";
  try {
    let backup;
    try { backup = JSON.parse(await chosen.files[0].text()); } catch { throw new Error("This file is not a backup of this firewall"); }
    const open = async (more) => {
      const { config } = await call("/api/backup/open", { backup, ...more });
      draft = { ...clone(EMPTY), ...config };
      page = "Network";
      save();
    };
    if (!backup || !backup.kind) return await open({});
    chosen.value = "";
    dialog("Open the locked backup", (close) => form([
      h("p", { className: "soft" }, `Version ${Number(backup.version)}, from ${new Date(backup.time * 1000).toLocaleString()}.`),
      field("Passphrase", input("passphrase", { type: "password", autocomplete: "off" }), "The one that you chose for the automatic backup"),
    ], "Open", async (data) => { await open({ passphrase: data.get("passphrase") }); close(); }, close));
  } catch (error) { problem.textContent = error.message; chosen.value = ""; }
}

const PAGES = {
  Dashboard: () => dashboardPage(),
  Devices: () => devicesPage(),
  Activity: () => activityPage(),
  Alerts: () => alertsPage(),
  Blocked: () => blockedPage(),
  "Intrusion prevention": () => intrusionPage(),
  Network() {
    const names = [...new Set([...live.interfaces.map((i) => i.name), ...draft.port_groups.map(groupPort), ...draft.vlans.map(vlanPort), ...Object.keys(draft.interfaces)])].filter((name) => ![VPN, OPENVPN, IKE, "ipsec0"].includes(name) && !name.startsWith("vpnout-") && !name.startsWith(OPENVPN_SITE) && !goneGroup(name)).sort();
    const alone = names.filter((name) => !groupOf(name));  // the others work only as a part of their group
    const shown = ZONES.filter((z) => z !== "VPN" || vpnOn());
    const wans = names.filter((name) => draft.interfaces[name] === "WAN");
    const role = (name) => wans.length === 1 ? "Main" : !draft.failover ? "Not chosen" : draft.failover.backup === name ? "Backup" : "Main";
    const useForInternet = (name) => { delete draft.network_services[name]; for (const key of ["time_server", "mdns", "guest_portal", "intrusion"]) if (networkOff(key, name) && !draft[key].networks.length) draft[key] = null; networkOff("dns_filter", name); networkOff("activity", name); setZone(name, "WAN"); };
    const unplanned = wans.filter((name) => { const plan = planned(draft, name); return !plan || plan.mode === "static" && !plan.gateway; });
    const setZone = (name, value) => { if (draft.failover && draft.interfaces[name] === "WAN") draft.failover = null; if (value !== "WAN") { const { [name]: _, ...rest } = draft.line_speeds; draft.line_speeds = rest; draft.one_to_one = draft.one_to_one.filter((n) => n.port !== name); if (draft.ipv6 && draft.ipv6.port === name) draft.ipv6 = null; } if (!value || value === "WAN") networkOff("ipv6", name); if (value) draft.interfaces[name] = value; else delete draft.interfaces[name]; save(); };
    const setManaged = (z, on) => { draft.management.zones = ["LAN", "MGMT"].filter((x) => x === z ? on : draft.management.zones.includes(x)); save(); };
    return [
      h("h1", {}, "Network"),
      part("Internet (WAN)", "The ports that lead to the internet. With two of them, the firewall uses the second one while the main one has no internet. It checks both every 5 seconds, and moves over after about 15 seconds without an answer.", null,
        simpleTable(["Port", "Status", "Address", "Role", ""], wans.map((name) => {
          const found = live.interfaces.find((i) => i.name === name);
          return [name, found ? found.up ? "Connected" : "Down" : "Missing", showAddress(name), role(name), [button("Address", () => editAddress(name), "plain", { ariaLabel: `Set the internet address of ${name}` }),
            wans.length > 1 && button("Stop using it", () => setZone(name, ""), "plain danger", { ariaLabel: `Stop using ${name} for the internet` })]];
        }), "No port leads to the internet yet. Choose one below."),
        h("div", { className: "filters" },
          wans.length === 2 && field("Main internet port", h("select", { ariaLabel: "Main internet port", onchange: (e) => { draft.failover = e.target.value ? { backup: wans.find((name) => name !== e.target.value) } : null; save(); } },
            h("option", { value: "" }, "Not chosen"), wans.map((name) => h("option", { value: name, selected: Boolean(draft.failover) && draft.failover.backup !== name }, name)))),
          wans.length === 2 && shareField(),
          alone.some((name) => draft.interfaces[name] !== "WAN") && field(wans.length ? "Add another internet port" : "Choose the internet port", h("select", { ariaLabel: "Add an internet port", onchange: (e) => e.target.value && useForInternet(e.target.value) },
            h("option", { value: "" }, "Choose…"), alone.filter((name) => draft.interfaces[name] !== "WAN").map((name) => h("option", { value: name }, `${name}, now ${draft.interfaces[name] || "not used"}`))))),
        wans.length === 2 && unplanned.length > 0 && h("p", { className: "notice" }, `Before you choose the main port, set with “Address” how ${unplanned.join(" and ")} gets its address. “Automatic” fits most internet connections.`),
        wans.length > 2 && h("p", { className: "notice" }, "A main port and a backup work with exactly two internet ports."),
        h("p", { className: "soft" }, "A port that you turn into an internet port stops giving addresses to devices, and the rules for its old zone no longer count for it. If a change ever cuts this page off, the firewall goes back to the old settings by itself.")),
      (wans.length === 2 || draft.wan_choices.length > 0) && part("Traffic for a chosen internet port", "Everything uses the main port, except what you send through the other one here, for example the TV or a backup to the cloud. If that port has no internet, this traffic uses the other one until it is back. The first match from the top counts.",
        draft.failover && button("Add", () => edit("wan_choices", null, { port: draft.failover.backup }), "", { ariaLabel: "Add traffic for an internet port" }),
        table("wan_choices", [["Name", (c) => c.name], ["Devices", (c) => shownDevices(c.source, "All")], ["Services", (c) => words(c.services, "All")], ["To", (c) => shownDevices(c.destination, "Everywhere")], ["Goes through", (c) => c.port]],
          draft.failover ? "Nothing yet." : "Choose the main internet port above first.", true)),
      ...(lineParts() || []),
      wans.length > 0 && ipv6Part(wans),
      part("Who can reach what", null, null,
        h("p", { className: "soft" }, "Read across: may a device in the zone on the left start a connection to the zone at the top? Everything is blocked until a rule allows it."),
        h("div", { className: "scroll" }, h("table", { className: "crossing" },
          h("thead", {}, h("tr", {}, h("td", {}), shown.map((z) => h("th", { scope: "col" }, `to ${z}`, h("small", {}, ZONE_HELP[z]))))),
          h("tbody", {}, shown.map((from) => h("tr", {}, h("th", { scope: "row" }, `from ${from}`), shown.map((to) => h("td", {}, crossing(from, to)))))))),
        h("p", { className: "soft" }, "Devices on the same network talk to each other directly, so the firewall cannot block that traffic.")),
      part("Interfaces", "Choose which zone each network port belongs to, and give it an address. A port without a zone is blocked.", null,
        h("div", { className: "scroll" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Interface", "Status", "Address", "Zone"].map((t) => h("th", {}, t)))),
          h("tbody", {}, names.map((name) => {
            const found = live.interfaces.find((i) => i.name === name);
            const vlan = draft.vlans.find((v) => vlanPort(v) === name);
            const group = groupOf(name), own = draft.port_groups.find((g) => groupPort(g) === name);
            if (group) return h("tr", {}, h("td", {}, name), h("td", {}, found ? (found.up ? "Connected" : "Down") : "Missing"), h("td", { colSpan: 2 }, h("small", {}, `Part of ${group.name}`)));
            return h("tr", {}, h("td", {}, name, own && [h("br", {}), h("small", {}, own.ports.join(", "))], vlan && [h("br", {}), h("small", {}, `VLAN ${vlan.name}`)]), h("td", {}, found ? (found.up ? "Connected" : "Down") : vlan || own ? "Not applied yet" : "Missing"), h("td", { className: "address" }, h("div", {}, showAddress(name)),
              draft.interfaces[name] && button("Change", () => editAddress(name), "plain", { ariaLabel: `Change the address of ${name}` })),
              h("td", {}, h("select", { ariaLabel: `Zone of ${name}`, onchange: (e) => {
                const value = e.target.value;
                if (value || draft.interfaces[name] === "WAN") return setZone(name, value);
                e.target.value = draft.interfaces[name] || "";  // the question can be answered with no
                stopUsing(name);
              } },
                h("option", { value: "" }, "No zone"), PORT_ZONES.map((z) => h("option", { value: z, selected: draft.interfaces[name] === z }, z)))));
          }))))),
      portsPart(),
      portLoginPart(),
      part("VLANs", "A VLAN is a separate network on the same cable. Choose its devices here, and the firewall puts them there. A switch or access point that sets the number itself works too. The firewall lets devices in different VLANs reach each other only if a rule allows it, also within one zone.",
        Object.keys(draft.interface_addresses).length > 0 && button("Add VLAN", addVlan),
        table("vlans", [["Name", (v) => v.name], ["Port", (v) => v.port], ["Number", (v) => v.id], ["Interface", vlanPort], ["Devices", vlanCell]],
          Object.keys(draft.interface_addresses).length ? "No VLANs." : "To add one, first give a port a fixed or automatic address above.")),
      draft.vlans.length + draft.vlan_switches.length > 0 && switchPart(),
      part("Static routes", "Needed only if another router in your network leads to more networks. A rule must still allow the traffic, also within one zone.",
        Object.keys(draft.interface_addresses).length > 0 && button("Add route", () => edit("routes")),
        table("routes", [["Name", (r) => r.name], ["Network", (r) => r.destination], ["Router", (r) => r.gateway]],
          Object.keys(draft.interface_addresses).length ? "No routes." : "To add one, first give the port that leads to the router a fixed address above.")),
      routingPart(),
      pairPart(),
      wans.length > 0 && guardPart(),
      part("Access to the firewall itself", "Keep port 443 open for this page. SSH uses 22 and Cockpit uses 9090.", null,
        h("div", { className: "choices" }, ["LAN", "MGMT"].map((z) => h("label", { className: "check" },
          h("input", { type: "checkbox", checked: draft.management.zones.includes(z), onchange: (e) => setManaged(z, e.target.checked) }), `Allow from ${z}`))),
        field("Open ports", input("ports", { value: draft.management.tcp_ports.join(", "), onchange: (e) => { draft.management.tcp_ports = ports(e.target.value); save(); } }))),
      certificatePart(),
    ];
  },
  Rules: () => [
    h("div", { className: "head" }, h("h1", {}, "Rules"), button("Add rule", () => edit("rules"), "main")),
    h("section", {}, h("p", { className: "soft" }, "The first rule that matches decides, so a new rule that blocks goes on top. Traffic that matches no rule is blocked."),
      table("rules", [
        ["Name", (r) => r.name], ["Direction", (r) => `${[zoneName(r.src_zone), ...(r.from_networks || []).map(networkName)].join(", ")} to ${[zoneName(r.dst_zone), ...(r.to_networks || []).map(networkName)].join(", ")}`], ["Source", (r) => shownDevices(r.source)],
        ["Destination", (r) => shownDevices(r.destination)], ["Services", (r) => words(r.services, "Any")], ["When", (r) => shownSchedule(r.schedule)],
        ["Action", (r) => h("span", { className: r.action }, ACTIONS[r.action] + (r.enabled === false ? " (off)" : ""))],
      ], "No rules yet, so nothing passes between zones. Add a rule to allow something.", true)),
    part("Rules inside a network", "For devices in the same network, by hardware address, before all other rules. Between two devices they work only if the devices are at different ports of a switch that this firewall makes (Network, Ports). Without a match, the traffic goes on to the rules above.", button("Add", () => edit("inside_rules"), "", { ariaLabel: "Add a rule inside a network" }),
      table("inside_rules", [["Name", (r) => r.name], ["Networks", (r) => r.networks.map(networkName).join(", ")], ["From", (r) => shownDevices(r.source)], ["To", (r) => shownDevices(r.destination)], ["Traffic", (r) => INSIDE_KIND[r.kind || "all"]],
        ["Action", (r) => h("span", { className: r.action }, ACTIONS[r.action])]], "None. To let only known devices into a network: allow them here, and block all others below.", true)),
  ],
  NAT: () => [
    h("h1", {}, "NAT"),
    part("Port forwards", "Let people on the internet reach one port on one of your servers.", button("Add port forward", () => edit("port_forwards"), "main"),
      table("port_forwards", [["Name", (f) => f.name], ["Internet port", (f) => `${f.port} ${f.protocol.toUpperCase()}`],
        ["Goes to", (f) => `${f.to_address}:${f.to_port || f.port}`], ["Zone", (f) => f.to_zone]], "No port forwards. Nothing inside can be reached from the internet."),
      natParts()),
    websitesPart(),
    oneToOnePart(),
    part("Outbound translation", "Devices in a zone share the firewall's internet address. A rule must still allow the traffic.", button("Add outbound translation", () => edit("outbound_nat")),
      table("outbound_nat", [["Name", (n) => n.name], ["Traffic from", (n) => n.src_zone], ["Appears as", (n) => n.snat_to || "The firewall's address"]], "None yet. A LAN with private addresses needs this to reach the internet.")),
  ],
  Objects: () => [
    h("h1", {}, "Objects"),
    part("Groups", "Put devices together, for example kids or cameras. You can use a group in rules, to isolate its devices, to allow a site for them, and to leave them out of ad blocking.", button("Add group", () => edit("address_groups"), "main"),
      table("address_groups", [["Name", (g) => g.name], ["Members", (g) => shownDevices(g.members, "None")], ["Set for it", groupSettings]], "No groups yet.")),
    part("Addresses", "Give a device or a network a name, then use the name in rules and groups.", button("Add address", () => edit("addresses")),
      table("addresses", [["Name", (a) => a.name], ["Address", (a) => a.value]], "No addresses yet.")),
    addressListPart(),
    part("Services", null, button("Add service", () => edit("services")), table("services", [["Name", (s) => s.name], ["Protocol", (s) => s.protocol.toUpperCase()], ["Ports", (s) => words(s.ports, "None")]], "No services yet. Add one such as web, TCP 80 and 443.")),
  ],
  "DHCP and DNS": () => {
    const inside = Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] !== "WAN").sort();
    return [
      h("h1", {}, "DHCP and DNS"),
      part("Networks", "With DHCP, devices get their address, gateway and DNS server from the firewall by themselves.", null,
        inside.length ? h("div", { className: "scroll" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Interface", "Zone", "Address of the firewall", "What it does", ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, inside.map((name) => {
            const plan = planned(draft, name), fixed = plan && plan.mode === "static";
            return h("tr", {}, h("td", {}, name), h("td", {}, draft.interfaces[name]), h("td", { className: "address" }, showAddress(name)),
              h("td", { className: "address" }, fixed || draft.network_services[name] ? showService(name) : "Needs a fixed address first"),
              h("td", { className: "tools" }, fixed ? button("Change", () => editService(name), "plain", { ariaLabel: `Change DHCP and DNS on ${name}` })
                : button("Set the address", () => editAddress(name), "plain", { ariaLabel: `Set the address of ${name}` })));
          })))) : h("p", { className: "soft" }, "No port is in LAN, DMZ or MGMT yet. Choose zones on the Network page.")),
      part("Devices with an address from the firewall", null, null, leaseTable()),
      part("Devices that always get the same address", "Use this for printers, servers and devices you make rules for. A device takes its new address when it reconnects.", button("Add device", () => edit("reservations"), "main"),
        table("reservations", [["Name", (r) => r.name], ["Hardware address", (r) => r.mac], ["Address", (r) => r.address]], "None yet.")),
      part("Where the firewall looks up names", "With encryption, your internet provider can't read or change the lookups. It still sees which servers your devices connect to, and the company you choose here sees the lookups instead. When you apply, the firewall tests it and goes back if it gets no answer.", null,
        takenNote("dns"), field("Encrypted DNS", h("select", { ariaLabel: "Encrypted DNS", onchange: (e) => { draft.secure_dns = e.target.value || null; save(); } }, Object.entries({ "": "Off", ...SECURE_DNS }).map(([value, text]) => h("option", { value, selected: value === (draft.secure_dns || "") }, text)))),
        !draft.secure_dns &&
        field("DNS servers", input("dns_servers", { value: draft.dns_servers.join(", "), onchange: (e) => { draft.dns_servers = e.target.value.split(",").map((s) => s.trim()).filter(Boolean); save(); } }),
          "For example 1.1.1.1, 9.9.9.9. Leave empty to use the ones your internet connection gives"),
        dnssecField()),
      namePart(),
    ];
  },
  "Network services": () => extrasPage(),
  "Ad blocking": () => {
    const now = dnsFilter(), before = dnsFilter(active()), names = Object.keys(draft.network_services).concat(vpnOn() ? [VPN] : []).sort(), on = before.networks.length > 0;
    const vlan = (name) => draft.vlans.find((v) => vlanPort(v) === name);
    return [
      h("h1", {}, "Ad blocking"),
      takenNote("filter"),
      h("div", { className: "columns" },
        part("Today", null, null, !on ? h("p", { className: "soft" }, "Ad blocking is off.") : !blocked ? h("p", { className: "soft" }, "The filter is starting.") : h("dl", {}, [
          ["Names looked up", blocked.asked.toLocaleString()], ["Blocked", blocked.blocked.toLocaleString()], ["Share", share(blocked.blocked, blocked.asked)], ["Names on the lists", blocked.size.toLocaleString()],
        ].map(([name, value]) => [h("dt", {}, name), h("dd", {}, value)]))),
        part("Networks", "Every device in a network that is on gets no answer when it looks up an ad server, so the ad does not load. Nothing is installed on the devices.", null,
          names.length ? simpleTable(["Network", "Zone", "Block ads and trackers"], names.map((name) => [
            [name === VPN ? "VPN" : name === "ipsec0" ? "IPsec" : name, vlan(name) && [h("br", {}), h("small", {}, `VLAN ${vlan(name).name}`)]], zoneOf(name),
            h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `Block ads on ${name}`, checked: now.networks.includes(name), onchange: (e) => toggleFilter("networks", name, e.target.checked) }),
              now.networks.includes(name) ? "On" : "Off", now.networks.includes(name) !== before.networks.includes(name) && h("small", { className: "soft" }, "not applied yet")),
          ])) : h("p", { className: "soft" }, "First turn on DNS for a network, on the page DHCP and DNS."))),
      part("What to block", null, null, h("div", { className: "options" }, Object.entries(LISTS).map(([name, [title, note]]) => h("label", { className: "check", "data-at": `list:${name}` },
        h("input", { type: "checkbox", checked: now.lists.includes(name), onchange: (e) => toggleFilter("lists", name, e.target.checked) }),
        h("span", {}, title, h("br", {}), h("small", { className: "soft" }, [note, listState(name)].filter(Boolean).join(". ")))))),
      h("p", { className: "soft" }, "The lists come from the ", h("a", { href: "https://github.com/hagezi/dns-blocklists", target: "_blank", rel: "noopener" }, "HaGeZi project"), " and update themselves every day.")),
      part("Safe search", "For the devices in the networks above. The settings of the browser cannot turn it off. A browser that is open can go on for a few minutes.", null, h("div", { className: "options" }, Object.entries(SAFE).map(([name, [title, note]]) => h("label", { className: "check" },
        h("input", { type: "checkbox", checked: now.safe.includes(name), onchange: (e) => toggleFilter("safe", name, e.target.checked) }),
        h("span", {}, title, h("br", {}), h("small", { className: "soft" }, note))))),
        !now.networks.length && now.safe.length > 0 && h("p", { className: "notice" }, "Turn on a network above, otherwise this does nothing.")),
      part("Block apps", "The app and its website stop working for the devices in the networks above. An app that is open can go on for a few minutes.", null,
        h("div", { className: "choices" }, BLOCKABLE.map((name) => h("label", { className: "check", "data-at": `app:${name}` }, h("input", { type: "checkbox", ariaLabel: `Block ${name}`, checked: now.apps.includes(name), onchange: (e) => toggleFilter("apps", name, e.target.checked) }), name))),
        !now.networks.length && now.apps.length > 0 && h("p", { className: "notice" }, "Turn on a network above, otherwise nothing is blocked.")),
      part("Allowed sites", "Exceptions from the lists and apps above, for every device or only for some. After you apply, a device can need a few minutes and a new browser window to notice.", button("Allow a site", () => allowSite()), exceptionTable(),
        changingAddresses(now.allow_for.flatMap((e) => e.devices))),
      part("Always blocked", null, null,
        listField("block", "Always blocked sites", "For example tiktok.com")),
      part("Devices without the filter", "Nothing on this page counts for these devices and groups.", null, devicePicker("skip", now.skip, { label: "Devices without the filter", use: (skip) => setFilter({ skip }) }), changingAddresses(now.skip)),
      on && blocked && part("Last blocked", "If something stopped working on a device, look here for what it needed.", null, simpleTable(["Time", "Device", "Name", ""], blocked.recent.slice(0, 15).map((b) => [
        new Date(b.time * 1000).toLocaleTimeString(), deviceName(b.device), b.name,
        allowCell(b.name, b.device, "")]), "Nothing was blocked yet.")),
      on && blocked && blocked.names.length > 0 && part("Most blocked today", null, null, simpleTable(["Name", "Times"], blocked.names)),
      part("YouTube ads", "YouTube, Facebook and Instagram send their ads from the same servers as the videos and posts, so no firewall can block them by name. A blocker inside the browser can. This file installs uBlock Origin Lite, a free ad blocker, in Chrome and Edge on a Windows PC.", null,
        h("p", {}, "Open the downloaded file on the PC, agree to the change, and restart the browser. The browser then shows “Managed by your organization”, because the blocker came from a file. The second file removes it again. It does not work in the YouTube app on phones and TVs."),
        h("div", { className: "choices reading" }, button("Download for Chrome and Edge", () => browserFile(true)), button("Download the file that removes it", () => browserFile(false), "plain"))),
    ];
  },
  Countries() {
    const chosen = () => ({ codes: [], incoming: true, outgoing: true, show: false, ...draft.countries }), now = chosen(), list = places || { codes: [] };
    const set = (changes) => { const next = { ...chosen(), ...changes }; draft.countries = next.codes.length || next.show ? { ...next, codes: [...next.codes].sort() } : null; save(); };
    const byName = (codes) => codes.map((code) => [code, countryName(code)]).sort((a, b) => a[1].localeCompare(b[1]));
    const direction = now.incoming && now.outgoing ? "both" : now.incoming ? "incoming" : "outgoing";
    return [
      h("h1", {}, "Countries"),
      part("Blocked countries", "No connection from or to servers in these countries. Many sites use servers in several countries, so a block can break more than you expect. Someone who uses a VPN or a server elsewhere is not stopped by this.", null,
        h("div", { className: "filters" },
          field("Block a country", h("select", { ariaLabel: "Block a country", onchange: (e) => e.target.value && set({ codes: [...chosen().codes, e.target.value] }) },
            h("option", { value: "" }, "Choose…"), byName(ALL_COUNTRIES.filter((code) => !now.codes.includes(code))).map(([code, name]) => h("option", { value: code }, name)))),
          now.codes.length > 0 && field("Direction", h("select", { ariaLabel: "Direction", onchange: (e) => set({ incoming: e.target.value !== "outgoing", outgoing: e.target.value !== "incoming" }) },
            [["both", "From and to these countries"], ["incoming", "Only connections from there"], ["outgoing", "Only connections to there"]].map(([value, text]) => h("option", { value, selected: value === direction }, text))))),
        simpleTable(["Country", "Code", ""], byName(now.codes).map(([code, name]) => [name, code, button("Remove", () => set({ codes: chosen().codes.filter((c) => c !== code) }), "plain danger", { ariaLabel: `Remove ${name}` })]), "No country is blocked."),
        h("label", { className: "check" }, h("input", { type: "checkbox", checked: now.show, onchange: (e) => set({ show: e.target.checked }) }), "Show the country of each address in the log"),
        active().countries && h("p", { className: list.problem ? "error" : "soft" }, list.month ? `The list is from ${new Date(`${list.month}-15T12:00`).toLocaleString(undefined, { month: "long", year: "numeric" })}. It updates every month.` : list.problem ? `The list could not be downloaded: ${list.problem}. Nothing is blocked yet. The firewall tries again every hour.` : "The list is downloading. Nothing is blocked yet."),
        countryCredit()),
    ];
  },
  VPN: () => [
    vpnTitle(),
    part("Reach your networks from elsewhere", "Phones and laptops connect with the free WireGuard app, or with what iPhones, iPads and Macs have built in, or with OpenVPN, if you turn those on below. Only the users below get in, each with a key of their own.", h("div", { className: "both" }, draft.vpn && button("Delete", removeVpn, "danger", { ariaLabel: "Delete the VPN" }), button(draft.vpn ? "Change" : "Set up the VPN", editVpn, draft.vpn ? "" : "main")),
      h("p", {}, !draft.vpn ? (active().vpn ? "You deleted the VPN in your draft. It keeps running until you apply." : "The VPN is not set up yet.") : !vpnOn() ? "The VPN is off. Its users are kept." : `On at ${draft.vpn.endpoint}, UDP port ${draft.vpn.port}. The firewall is ${draft.vpn.address.split("/")[0]} inside the VPN.`,
        draft.vpn && !same(draft.vpn, active().vpn) && [h("br", {}), h("small", {}, "not applied yet")]),
      vpnOn() && movedTo() && h("p", { className: "notice" }, `The internet address of the firewall is now ${movedTo()}, so devices do not find it at ${draft.vpn.endpoint}. Change it here and in the WireGuard app of each device. If it changes often, use a name from a dynamic DNS service instead.`)),
    vpnOn() && !(draft.vpn_sites.length && !draft.vpn_users.length) && vpnSteps(),
    ...(draft.vpn ? [...userParts(), ikePart(), openvpnPart(), sitePart()] : []),
    ipsecPart(),
    openvpnSitePart(),
    servicePart(),
  ],
  Templates: () => [
    h("h1", {}, "Templates"),
    templatePart(),
    part("Isolate a device", "Cuts the device off from every other zone, the internet and this firewall, also for connections that are already open. It can still reach devices on its own network, because that traffic does not pass through the firewall. A device that changes its IP address escapes.",
      button("Isolate a device", () => edit("isolated_devices"), "main"),
      table("isolated_devices", [["Name", (d) => d.name], ["Device or group", (d) => shownDevice(d.address)]], "No device is isolated.")),
    part("Friction Mode", "Makes connections drop again and again, at irregular moments, so that videos and games are no fun: everything on the device, or only the apps and sites you choose. Use it only for devices that you are responsible for. Traffic inside its own network does not pass the firewall and is not affected.",
      button("Add", () => edit("friction"), "", { ariaLabel: "Add Friction Mode" }),
      table("friction", [["Name", (d) => d.name], ["Devices", (d) => shownDevices(slowDevices(d))], ["What", (d) => slowSites(d).length ? `Only ${slowSites(d).join(", ")}` : "Everything"], ["Works, then stops", (d) => `about ${d.works} s, then ${d.stops} s`], ["When", (d) => shownSchedule(d.schedule)]], "No device is in Friction Mode."),
      doubles("friction"),
      changingAddresses(draft.friction.flatMap(slowDevices))),
    part("Speed limits", "Keeps devices, groups or whole networks and VLANs from using up the internet connection. It counts only for the internet, not between your own networks. If several limits match a device, the lowest one decides.",
      button("Add", () => edit("limits"), "", { ariaLabel: "Add a speed limit" }),
      table("limits", [["Name", (l) => l.name], ["For", (l) => [...(l.networks || []).map(networkName), ...(l.devices || []).map(shownDevice)].join(", ")], ["Download", (l) => l.down ? `${l.down} Mbit/s` : "No limit"], ["Upload", (l) => l.up ? `${l.up} Mbit/s` : "No limit"], ["Counts for", (l) => l.together ? "All together" : "Each device"], ["When", (l) => shownSchedule(l.schedule)]], "No speed limits."),
      doubles("limits"),
      changingAddresses(draft.limits.flatMap((l) => l.devices || []))),
    part("Guest: internet only", "These devices can reach the internet, but not your other zones or this firewall. They can use DNS and DHCP from this firewall if you turned them on. Otherwise they need a DNS server on the internet, such as 1.1.1.1.",
      button("Add guest network", () => edit("guest_networks")),
      table("guest_networks", [["Name", (g) => g.name], ["Zone", (g) => g.zone], ["Addresses", (g) => g.address]], "No guest networks.")),
  ],
  Log() {
    const zones = (t) => [zoneOf(t.in), zoneOf(t.out)];
    const all = everything.Log || traffic;
    const shown = searched(all, "Log", trafficLine).filter((t) => (!filter.zone || zones(t).includes(filter.zone)) && (!filter.action || (t.action === "allow") === (filter.action === "allow")));
    const pick = (key, label, options) => field(label, h("select", { ariaLabel: label, onchange: (e) => { filter[key] = e.target.value; render(); } },
      options.map(([value, text]) => h("option", { value, selected: filter[key] === value }, text))));
    return [
      h("h1", {}, "Log"),
      h("section", {},
        h("p", { className: "soft" }, "Traffic since the last start. Blocked traffic is listed, except announcements that devices send to everyone and most IPv6. To list allowed traffic, turn on “Write matches to the log” in a rule. During a flood, only some packets are listed."),
        searchBar("Log", "/api/traffic/all", shown, TRAFFIC_COLUMNS, trafficLine, pick("zone", "Zone", [["", "All zones"], ...ZONES.map((z) => [z, z])]),
          pick("action", "Action", [["", "Allowed and blocked"], ["allow", "Allowed"], ["deny", "Blocked"]])),
        trafficTable(shown.slice(0, MOST_ROWS), all.length ? "Nothing matches this filter." : "Nothing was logged since the last start.", true),
        all.some((t) => t.source_country || t.destination_country) && countryCredit()),
    ];
  },
  "Other firewalls": () => othersPage(),
  Terminal: () => terminalPage(),
  Backup: () => [
    h("h1", {}, "Backup"),
    part("Save a backup", "The file holds all settings of the firewall. It does not hold your password, phone code or certificate, or the private key of the VPN. On a new machine, VPN devices need new settings.", null,
      h("div", {}, button("Download backup", download, "main")), h("p", { className: "error", id: "backup-error", role: "alert" })),
    autoBackupPart(),
    part("Restore a backup", "The file opens as a draft. Nothing changes until you review and apply it.", null,
      field("Backup file", h("input", { type: "file", accept: ".json,.fwbackup", onchange: (e) => openBackup(e.target) })), h("p", { className: "error", id: "restore-error", role: "alert" })),
  ],
  Updates: () => updatesPage(),
  History() {
    const all = everything.History || audit, shown = searched(all, "History", auditLine);
    const state = (v) => v.version === live.confirmed ? "In use" : v.version === live.pending ? "Waiting for a confirm" : v.kept ? "Kept before" : "Undone";
    return [
      h("h1", {}, "History"),
      part("Versions", "Every change you apply is a version. The firewall keeps the last 50.", null, !versions.length ? h("p", { className: "soft" }, "No version is saved yet.") : h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Version", "Applied", "By", "Status", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, versions.slice(0, moreVersions ? 50 : 8).map((v) => h("tr", {}, h("td", {}, v.version), h("td", {}, v.time ? new Date(v.time * 1000).toLocaleString() : ""), h("td", {}, v.user), h("td", {}, state(v)), h("td", { className: "tools" },
          button("What changed", () => showVersion(v.version), "plain reading", { ariaLabel: `What changed in version ${v.version}` }),
          !live.pending && v.version !== live.confirmed && button("Bring back", () => restoreVersion(v.version), "plain", { ariaLabel: `Bring back version ${v.version}` }))))))),
        !moreVersions && versions.length > 8 && h("div", {}, button("Show all versions", () => { moreVersions = true; render(); }, "plain reading"))),
      programsPart(),
      part("Who did what", null, null, searchBar("History", "/api/audit/all", shown, AUDIT_COLUMNS, auditLine),
        h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, AUDIT_COLUMNS.map((t) => h("th", {}, t)))),
          h("tbody", {}, shown.slice(0, MOST_ROWS).map((e) => h("tr", {}, auditLine(e).map((text) => h("td", {}, text)))))))),
    ];
  },
  Users: () => [
    h("h1", {}, "Users"),
    part("Who can sign in", "Everyone has their own password and phone code, so the history shows who did what.", button("Add user", () => editUser(), "main"),
      h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Name", "Role", "Login", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, users.map((u) => h("tr", {}, h("td", {}, u.user, u.user === session.user && " (you)"), h("td", {}, u.role), h("td", {}, userState(u), u.outside && [h("br", {}), h("small", {}, "Password checked by your server")]), h("td", { className: "tools" },
          u.user !== session.user && button("Change role", () => editUser(u), "plain", { ariaLabel: `Change role of ${u.user}` }),
          button("New login link", () => newLink(u.user), "plain", { ariaLabel: `New login link for ${u.user}` }),
          u.user !== session.user && button("Delete", () => deleteUser(u.user), "plain danger", { ariaLabel: `Delete ${u.user}` })))))))),
    signInPart(),
    part("What the roles may do", null, null, Object.entries(ROLES).map(([role, text]) => h("p", {}, h("strong", {}, role), ` ${text}.`))),
  ],
};
const pages = () => Object.keys(PAGES).filter((name) => ["Users", "Activity", "Blocked"].includes(name) ? session.role === "Admin" : ["Backup", "Terminal"].includes(name) ? canChange() : true);

// For an auditor, every control that is not marked for reading goes away or is switched off. The firewall itself also refuses their changes.
function readOnly(main) {
  for (const node of main.querySelectorAll("button, select, input")) {
    if (node.closest(".reading")) continue;
    if (node.tagName === "INPUT") node.disabled = true;
    else if (node.closest(".crossing")) node.replaceWith(h("div", { className: `cell ${node.className}` }, node.textContent));
    else node.replaceWith(node.tagName === "SELECT" ? node.selectedOptions[0].textContent : "");
  }
  return main;
}

/* ---------- what changed ---------- */

const SECTIONS = {
  interfaces: "Zone of", management: "Access to the firewall", addresses: "Address", address_groups: "Group", services: "Service", rules: "Rule",
  outbound_nat: "Outbound translation", port_forwards: "Port forward", isolated: "Isolated devices", isolated_devices: "Isolated device", friction: "Friction Mode", network_templates: "Network template", vpn_services: "VPN service", device_info: "Name and picture of", limits: "Speed limit", guest_networks: "Guest network",
  interface_addresses: "Address of", port_groups: "Ports as one", port_logins: "Sign-in at", inside_rules: "Rule inside a network", vlans: "VLAN", device_vlans: "VLAN of", vlan_switches: "Switch or access point", vlan_others: "Devices without a VLAN", vpn: "VPN", vpn_users: "VPN user", vpn_groups: "VPN user group", vpn_devices: "VPN key", openvpn: "OpenVPN", ike: "VPN of iPhones, iPads and Macs", vpn_sites: "Site", network_services: "DHCP and DNS on", reservations: "Device with a fixed address",
  dns_servers: "DNS servers", secure_dns: "Encrypted DNS", routes: "Static route", dns_filter: "Ad blocking", activity: "Activity", countries: "Countries", block_page: "Page for blocked sites", blocked: "Records of what was blocked", decoys: "Decoy", failover: "Backup connection", wan_choices: "Traffic for an internet port",
  address_lists: "Address list", one_to_one: "1:1 NAT", nat_reflection: "Port forwards from inside", wan_guard: "Protection of the internet ports", line_speeds: "Speed of the line on", priorities: "Priority", dns_names: "Name", dnssec: "Check signed answers (DNSSEC)",
  time_server: "Time server", mdns: "Finding devices in other networks", dynamic_dns: "Dynamic DNS name", notices: "Notification", syslog: "Log server", ipv6: "IPv6", auto_backup: "Automatic backup", guest_portal: "Sign-in page for guests", ipsec_sites: "Site with IPsec", openvpn_sites: "Site with OpenVPN", routing: "Dynamic routing", intrusion: "Intrusion protection", pair: "Second firewall", websites: "Website", other_firewalls: "Other firewall", watched_by: "Code for another firewall", settings_given: "Settings for other firewalls", settings_from: "Settings from another firewall", flow_export: "Records of connections", sign_in_server: "Server for logins",
};
const LABELS = { firewall: "From", parts: "What", host: "Name on the internet", to_address: "Address of the server", to_port: "Port on the server", openings: "Open to the internet", ignore: "Ignored rules", groups: "Looks for", passphrase: "Passphrase", url: "Address of the folder", notice: "Sent with the email notification", user: "User name", ours: "Our networks", start: "Who may start connections", prefix: "Prefix for your networks", share: "Share of the backup port, in percent", private: "Block private addresses", spoofed: "Block our own addresses", server: "Server", protocol: "Protocol", secret: "Password", certificate: "Fingerprint of its certificate", contact: "Whom to contact", https: "Also for https sites", zone: "Zone", address: "Address", gateway: "Gateway", port: "Port", from: "From", to: "To", zones: "Zones", tcp_ports: "Open ports", mode: "How it gets its address", dns: "DNS servers", dhcp: "Addresses it gives out", endpoint: "Internet address", enabled: "Turned on", order: "Order", networks: "Networks", lists: "Lists", allow: "Allowed for every device", allow_for: "Allowed for some devices", block: "Always blocked", skip: "Devices without it", days: "Days to keep", codes: "Blocked", incoming: "Connections from there", outgoing: "Connections to there", show: "Shown in the log", backup: "Backup port", apps: "Apps", safe: "Safe search", access: "In general", devices: "Devices and groups", vpn: "VPN apps", vpn_servers: "Allowed VPN servers", service: "Goes through the VPN service", down: "Download, in Mbit/s", up: "Upload, in Mbit/s", together: "Shared by all", kind: "Picture", device: "Device", vlan: "VLAN", by: "Put there by", unsigned: "Old device", server: "Server", public_key: "Key of the server", key: "Key of this firewall", preshared: "Has a second key", value: "" };
const WHAT = { added: "New", removed: "Removed", changed: "Changed", order: "New order" };
const shownItem = (item) => item && item.site ? `${item.site} (${shownDevices(item.devices)})` : IP.test(item) || MAC.test(item) ? shownDevice(item) : SAFE[item] ? SAFE[item][0] : SECURE_DNS[item] || item;
const shownValue = (value, other) => value === null ? ([true, "off"].includes(other) ? (other === true ? "no" : "yes") : "none") : value === true ? "yes" : value === "off" ? "no" : Array.isArray(value) ? value.map(shownItem).join(", ") : value.days && value.from ? shownSchedule(value) : typeof value === "object" ? Object.values(value).join(" to ") : ACTIONS[value] || MODES[value] || { main: "They join the main network", refuse: "They are not let in" }[value] || String(value);

function labelOf(section, key) {
  if (section === "network_templates" && key === "allow") return "Allowed sites";
  if (section === "network_templates" && key === "block") return "Blocked sites";
  if (section === "port_groups") return { kind: "Works as", ports: "Ports", apart: "Ports kept apart" }[key] ?? key;
  const spec = KINDS[section] && KINDS[section].fields.find((f) => f.key === key);
  return spec ? spec.label : LABELS[key] ?? key;
}

// The names of ports and pictures as a person knows them.
const inWords = (key, value) => /^[0-9a-f]{64}$/.test(value) ? `${value.slice(0, 8)}…` : key === "secret" && value ? `saved (${value.slice(1, 5)})` : key === "parts" && value ? value.map((part) => SHARED_PARTS[part][0]) : key === "firewall" && value ? value : ["networks", "from_networks", "to_networks"].includes(key) && Array.isArray(value) ? value.map(networkName) : key === "kind" && value ? GROUP_KIND[value] || INSIDE_KIND[value] || kindName(value) : key === "vlan" && value ? networkName(value) : key === "by" && value ? { switch: "Switch or access point", firewall: "This firewall" }[value] : key === "access" ? { open: "Everything works, except what is blocked", only: "Only the chosen apps and sites work" }[value] || value : value;

function changeList(changes, undo = null) {
  if (!changes.length) return h("p", { className: "soft" }, "Nothing is different.");
  return h("ul", { className: "changes" }, changes.map((c) => h("li", { className: c.what },
    h("strong", {}, c.what === "order" ? c.section === "rules" ? "Order of the rules" : c.section === "inside_rules" ? "Order of the rules inside a network" : c.section === "priorities" ? "Order of what goes first" : "Order of the traffic for internet ports" : `${SECTIONS[c.section] || c.section} ${MAC.test(c.name) ? shownDevice(c.name) : c.name}`.trim()), h("span", { className: "what" }, WHAT[c.what]), undo && button("Undo", () => undo(c), "plain", { ariaLabel: `Undo: ${SECTIONS[c.section] || c.section} ${c.name}`.trim() }),
    c.what !== "removed" && c.fields.map(({ key, before, after }) => {
      const label = labelOf(c.section, key), shown = (value, other) => shownValue(inWords(c.section === "settings_given" ? "parts" : key, value), other);
      return h("div", {}, label && `${label}: `, c.what !== "added" && [h("del", {}, shown(before, after)), " "], h("ins", {}, shown(after, before)));
    }))));
}

function showVersion(version) {
  const others = versions.map((v) => v.version).filter((n) => n !== version);
  const before = versions.filter((v) => v.version < version && v.kept)[0];
  dialog(`Version ${version}`, (close) => {
    const list = h("div", { ariaLive: "polite" });
    const compare = async (old) => {
      try { list.replaceChildren(changeList(await call("/api/versions/compare", { old: old ? Number(old) : null, new: version }))); } catch (error) { list.replaceChildren(h("p", { className: "error" }, error.message)); }
    };
    compare(before && before.version);
    return h("div", { className: "stack" },
      field("What changed since", h("select", { name: "old", onchange: (e) => compare(e.target.value) },
        others.map((n) => h("option", { value: n, selected: before && before.version === n }, `Version ${n}`)), h("option", { value: "", selected: !before }, "Nothing (show everything)"))),
      list, h("div", { className: "actions" }, button("Close", close, "main")));
  });
}

function restoreVersion(version) {
  dialog(`Bring back version ${version}?`, (close) => form(
    h("p", {}, "It replaces the current settings and ends open connections. If this page then no longer reaches the firewall, the current settings come back by themselves."), "Bring it back",
    async () => { const result = await call("/api/restore", { version }); close(); await waiting(result); }, close));
}

/* ---------- older versions of the firewall itself ---------- */

const programsPart = () => older && part("Older versions of the firewall", `Version ${older.version} is in use. Each update keeps the version before it, with the settings that were in use then.`, null,
  older.problem && h("p", { className: "error" }, `Version ${older.problem.version} did not work here on ${new Date(older.problem.time * 1000).toLocaleString()}, so the present one came back: ${older.problem.problem}`),
  !older.kept.length ? h("p", { className: "soft" }, "None yet. The next update keeps the present one.") : h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Version", "In use until", ""].map((t) => h("th", {}, t)))),
    h("tbody", {}, older.kept.map((p) => h("tr", {}, h("td", {}, p.version), h("td", {}, new Date(p.time * 1000).toLocaleString()), h("td", { className: "tools" },
      session.role === "Admin" && !live.pending && button("Go back", () => goBack(p), "plain", { ariaLabel: `Go back to version ${p.version}` }))))))));

function goBack(program) {
  dialog(`Go back to version ${program.version}?`, (close) => form(
    [h("p", {}, program.settings ? `The firewall installs version ${program.version} again, with the settings it had. Newer settings stay in the list of versions, but newer features stop.` : `The firewall installs version ${program.version} again.`),
      h("p", {}, "It takes a minute or two. Open connections end, and everyone must sign in again. If the older version does not work here, the present one comes back by itself.")], "Go back",
    async () => { await call("/api/programs/go-back", { version: program.version }); close(); toast("Going back. Sign in again in about two minutes."); }, close));
}

/* ---------- the certificate of this page ---------- */

const PAGE_CERTIFICATE = {
  bring: ["Use my own", "From the authority of your company, or one that you bought. Two files in the PEM format: the certificate (with those above it, if there are any) and its private key."],
  make: ["Make a new one", "The firewall makes a new certificate with its name and present addresses. It is signed by nobody, so browsers warn until someone trusts it."],
  first: ["Back to the first one", "The one that the firewall made when it was installed."],
};

const certificatePart = () => pageCertificate && part("Certificate of this page", "It proves to the browser that this really is the firewall.", session.role === "Admin" && button("Change", changeCertificate, "", { ariaLabel: "Change the certificate of this page" }),
  h("div", { className: "scroll" }, h("table", {}, h("tbody", {}, [
    ["For", pageCertificate.names.join(", ") || "No names, so every browser warns"],
    ["Signed by", pageCertificate.own ? "Nobody else. Browsers warn until someone trusts it" : pageCertificate.issuer],
    ["Ends", `${new Date(pageCertificate.until * 1000).toLocaleDateString()} (${pageCertificate.days < 0 ? "over" : `${pageCertificate.days} days`})`],
    ["Fingerprint (SHA-256)", h("code", {}, pageCertificate.print.toUpperCase().match(/../g).join(":"))],
  ].map(([name, value]) => h("tr", {}, h("th", { scope: "row" }, name), h("td", {}, value)))))));

function changeCertificate() {
  const files = h("div", {}, field("Certificate", h("input", { type: "file", name: "certificate", accept: ".pem,.crt,.cer,.txt" })),
    field("Private key", h("input", { type: "file", name: "key", accept: ".pem,.key,.txt" }), "Leave this empty if the key is in the first file. A key with a password does not work"));
  const hint = h("p", { className: "hint" });
  const show = (way) => { files.hidden = way !== "bring"; hint.textContent = PAGE_CERTIFICATE[way][1]; };
  const ways = Object.keys(PAGE_CERTIFICATE).filter((way) => way !== "first" || !pageCertificate.first);
  show(ways[0]);
  dialog("Certificate of this page", (close) => form([
    field("What to do", h("select", { name: "way", onchange: (e) => show(e.target.value) }, ways.map((way) => h("option", { value: way }, PAGE_CERTIFICATE[way][0])))), hint, files,
    h("p", {}, "It is used at once, and the page loads again. If a certificate cannot be loaded later, the first one is used, so you are not locked out."),
    h("p", {}, "Firewalls that watch this one need a new code (Other firewalls, Make a code)."),
  ], "Use it", async (data) => {
    const way = data.get("way"), text = (name) => files.querySelector(`[name=${name}]`).files[0]?.text() ?? "";
    if (way === "bring" && !files.querySelector("[name=certificate]").files.length) throw new Error("Choose the file with the certificate.");
    await call("/api/certificate", { way, ...(way === "bring" ? { certificate: await text("certificate"), key: await text("key") } : {}) });
    close();
    location.reload();
  }, close));
}

/* ---------- searching the logs ---------- */

// Every word must be in the line as it is shown.
const searched = (list, name, line) => {
  const wanted = filter[name].toLowerCase().split(/\s+/).filter(Boolean);
  return wanted.length ? list.filter((item) => { const text = line(item).join(" ").toLowerCase(); return wanted.every((word) => text.includes(word)); }) : list;
};
const MOST_ROWS = 300;

function searchBar(name, path, shown, titles, line, ...more) {
  const problem = h("p", { className: "error", role: "alert" });
  return [h("div", { className: "filters reading" },
    field("Search", name === "Log" ? deviceSearch(name, "Address, name, port…") : input("search", { type: "search", ariaLabel: "Search", value: filter[name], placeholder: "User, event, version…", oninput: (e) => { filter[name] = e.target.value; render(); } })), more,
    h("div", { className: "tools" },
      everything[name] ? button("Back to the latest", () => { everything[name] = null; refresh(); }) : button("Include older entries", async (e) => {
        e.target.disabled = true;
        try { everything[name] = await call(path); render(); } catch (error) { problem.textContent = error.message; e.target.disabled = false; }
      }),
      button("Export", () => saveFile(new Blob([csv([titles, ...shown.map(line)])], { type: "text/csv" }), `firewall-${name.toLowerCase()}-${new Date().toISOString().slice(0, 10)}.csv`), "", { disabled: !shown.length }))),
  problem, h("p", { className: "soft", role: "status" }, `${shown.length === 1 ? "1 entry" : `${shown.length} entries`}${everything[name] ? ", with older ones" : ""}${shown.length > MOST_ROWS ? `. The newest ${MOST_ROWS} are shown, the export has all` : ""}.`)];
}

// A spreadsheet would run text that starts like a formula, and a login name can be anything.
const csv = (rows) => rows.map((row) => row.map((cell) => `"${String(cell).replace(/^([=+\-@\t\r])/, "'$1").replaceAll('"', '""')}"`).join(",")).join("\r\n") + "\r\n";
const TRAFFIC_COLUMNS = ["Time", "Action", "From", "To", "Service", "Reason"], AUDIT_COLUMNS = ["Time", "Event", "User", "From", "Details"];
const auditLine = (e) => [new Date(e.time * 1000).toLocaleString(), e.event, e.user, e.source, e.detail];

/* ---------- users ---------- */

function editUser(user = null) {
  const forever = !user || !user.until, last = field("Last day", input("until", { type: "date", value: user && user.until || "" }), "On the next day, the login and open pages stop working");
  last.hidden = forever;
  dialog(user ? `Role of ${user.user}` : "Add user", (close) => form([
    !user && field("User name", input("user"), "Letters, digits, dots and dashes"),
    field("Role", h("select", { name: "role" }, Object.entries(ROLES).reverse().map(([role, text]) => h("option", { value: role, selected: user && user.role === role }, `${role}: ${text}`)))),
    field("How long", h("select", { ariaLabel: "How long", onchange: (e) => { last.hidden = !e.target.value; if (last.hidden) last.querySelector("input").value = ""; } }, h("option", { value: "" }, "Without an end"), h("option", { value: "day", selected: !forever }, "Until a day"))),
    last,
    !user && active().sign_in_server && h("label", { className: "check" }, h("input", { type: "checkbox", name: "outside" }), h("span", {}, "The password is the one on your server", h("br", {}), h("small", { className: "soft" }, `${active().sign_in_server.server} checks it at every login. The user name must be the same there`))),
  ], user ? "Change role" : "Make login link", async (data) => {
    const role = data.get("role"), name = user ? user.user : data.get("user").trim();
    if (!user && users.some((u) => u.user === name)) throw new Error("There is a user with this name already.");
    const made = await call(user ? "/api/users/role" : "/api/users/invite", { user: name, role, until: data.get("until") || null, ...(data.get("outside") && { outside: true }) });
    close();
    if (!user) showLink(name, made.code);
    await refresh();
  }, close));
}

function newLink(user) {
  dialog(`New login link for ${user}?`, (close) => form(h("p", {}, "With the link, the user chooses a new password and connects a new phone. The old login works until then."), "Make login link", async () => {
    const made = await call("/api/users/invite", { user });
    close();
    showLink(user, made.code);
    await refresh();
  }, close));
}

function showLink(user, code) {
  const link = `${location.origin}/#setup=${code}`, copied = h("span", { className: "hint", role: "status" });
  dialog(`Login link for ${user}`, (close) => h("div", { className: "stack" },
    h("p", {}, "Send this link to the user. They open it, choose a password and connect their phone. It works once, for 24 hours, from a network that can reach this page."),
    h("pre", {}, link),
    h("p", { className: "notice" }, "Whoever has the link can use it, so send it privately. It is shown only now."), copied,
    h("div", { className: "actions" }, button("Copy link", async () => {
      try { await navigator.clipboard.writeText(link); copied.textContent = "Copied."; } catch { copied.textContent = "Your browser did not allow it. Select the link and copy it."; }
    }), button("Done", close, "main"))));
}

function deleteUser(user) {
  dialog(`Delete ${user}?`, (close) => form(h("p", {}, "They are signed out at once and cannot sign in any more. What they did stays in the history."), "Delete", async () => {
    await call("/api/users/delete", { user });
    close();
    await refresh();
  }, close));
}

function userState(u) {
  const until = (t) => new Date(t * 1000).toLocaleString();
  const end = u.until && new Date(`${u.until}T12:00`).toLocaleDateString();
  return [u.over ? h("span", { className: "deny" }, `Ended after ${end}`) : u.locked_until ? `Locked until ${until(u.locked_until)}` : u.active ? "Active" : "Not set up yet", u.invited_until > 0 && [h("br", {}), h("small", {}, `Login link works until ${until(u.invited_until)}`)], end && !u.over && [h("br", {}), h("small", {}, `Ends after ${end}`)]];
}

/* ---------- applying a change ---------- */

// The change may have cut this page off, so show the countdown before asking the firewall anything else.
async function waiting(result, config, move = null) {
  stored.set("confirm", { version: result.version, token: result.token, move, keeps: result.keeps });
  stored.set("draft", null);
  if (config) draft = clone(config);
  renew = true;
  live.pending = pendingSeen = result.version;
  deadline = Date.now() + result.seconds * 1000;
  render();
  keepMine();
  await refresh(true).catch(render);
}

async function review() {
  let preview;
  try { preview = await call("/api/preview", { config: draft }); } catch (error) {
    return dialog("This draft has a problem", (close) => [h("p", { className: "error" }, error.message), h("div", { className: "actions" }, button("Close", close, "main"))]);
  }
  const move = movesTo(draft), problem = h("p", { className: "error", role: "alert" });
  const undo = async (change) => {
    try { await putBack(change); } catch (error) { problem.textContent = error.message; return; }
    problem.closest("dialog").close();
    save();
    if (isChanged()) review(); else toast("Nothing is left to apply.");
  };
  const list = changeList(preview.changes, undo);
  dialog("Apply this change?", (close) => form([
    move && h("p", { className: "notice" }, move.address
      ? `This page moves to ${newPage(move.address)}. After you apply, use the link that appears to open it there. That also keeps the change. Your browser shows its certificate warning again, because the address is new to it.`
      : `This changes the address of ${move.port}, which this page uses. If the page does not come back, the old address returns after 90 seconds.`),
    h("div", { className: "stack" }, list, problem),
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "end", checked: takesAccessAway() }), "End open connections, so that the change counts for them too"),
    h("details", {}, h("summary", {}, "Show the generated nftables rules"), h("pre", {}, preview.rules)),
    h("p", { className: "hint" }, "It starts at once. You can undo it afterwards. If it cuts this page off from the firewall, the old settings come back by themselves."),
  ], "Apply", async (data) => {
    const result = await call("/api/apply", { config: draft, end_connections: data.has("end") });
    close();
    await waiting(result, draft, move);
  }, close));
}

function bar() {
  if (live.pending) {
    const mine = stored.get("confirm"), problem = h("p", { className: "error", role: "alert" });
    const run = (work) => async (event) => {
      event.target.disabled = true;
      try { await work(); stored.set("confirm", null); draft = null; await refresh(); } catch (error) { problem.textContent = error.message; event.target.disabled = false; }
    };
    if (mine && mine.version === live.pending && mine.keeps) return h("div", { className: "bar", role: "status" }, h("span", { className: "spinner", ariaHidden: "true" }), h("p", {}, "Applying your change."));
    const move = mine && mine.version === live.pending && mine.move && mine.move.address;
    const ours = mine && mine.version === live.pending && !move;
    return h("div", { className: ours && !offline ? "bar" : "bar waiting", role: "status" },
      ours && !offline ? h("span", { className: "spinner", ariaHidden: "true" }) : h("span", { className: "clock", id: "clock" }, clockText()),
      h("p", {}, move ? `The firewall moves to ${newPage(move)}. Open it there, or the old address comes back when the time is up.`
        : ours && offline ? "The firewall does not answer yet. If your change cut you off, wait: the old settings come back when the time is up, and this page continues by itself."
        : ours ? "Your change is running. This page checks that it still reaches the firewall. You do not need to do anything."
        : `Version ${live.pending} was applied from another place, and is being checked there.`),
      problem,
      button("Undo now", run(() => call("/api/cancel", {}))),
      move && h("a", { className: "main", href: `${newPage(move)}#confirm=${mine.token}`, target: "_blank", rel: "noopener" }, "Open the new address"));
  }
  if (offline) return h("div", { className: "bar waiting", role: "status" }, h("p", {}, "The firewall does not answer. This page shows old information and keeps trying."));
  if (!isChanged()) {
    const done = stored.get("done");
    if (!done || done.version !== live.confirmed || !canChange()) return null;
    return h("div", { className: "bar done", role: "status" }, h("p", {}, "Your change is in use."),
      done.before && button("Undo this change", () => undoLast(stored.get("done"))), button("×", () => { stored.set("done", null); render(); }, "plain", { ariaLabel: "Hide this message" }));
  }
  return h("div", { className: "bar" }, h("p", {}, "You have changes that are not applied yet."),
    button("Discard", () => { draft = active(); save(); }), button("Review and apply", review, "main"));
}

function undoLast(done) {
  dialog("Undo your last change?", (close) => form(h("p", {}, `The settings from before come back (version ${done.before}). What you changed is still on the History page.`), "Undo it", async () => { const result = await call("/api/restore", { version: done.before }); stored.set("done", null); close(); await waiting(result); }, close));
}

function clockText() {
  const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

/* ---------- frame ---------- */

const ICONS = {
  Dashboard: "M4 18a9 9 0 1 1 16 0M12 14l4-5", Activity: "M3 12h4l3-8 4 16 3-8h4", Devices: "M4 5h12v9H4zM2 17h12M17 9h5v11h-5z", "Intrusion prevention": "M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6zM12 8v5M12 16h.01", Blocked: "M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6zM9.5 9.5l5 5M14.5 9.5l-5 5", Alerts: "M6 16v-5a6 6 0 0 1 12 0v5l2 2H4zM10 21h4", Network: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", Rules: "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01", NAT: "M4 8h15l-4-4M20 16H5l4 4",
  Objects: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z", "DHCP and DNS": "M4 5h16v5H4zM4 14h16v5H4zM7.5 7.5h.01M7.5 16.5h.01",
  "Network services": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5h4",
  "Ad blocking": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M5.7 5.7l12.6 12.6",
  Countries: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18",
  VPN: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3", Templates: "M13 3 5 14h6l-1 7 8-11h-6z", Log: "M6 3h12v18H6zM9 8h6M9 12h6M9 16h4",
  "Other firewalls": "M3 5h10v6H3zM11 13h10v6H11zM7 11v5h4M6 8h.01M14 16h.01",
  Terminal: "M3 5h18v14H3zM7 10l3 2.5-3 2.5M12.5 15.5H17", Backup: "M12 4v11M7.5 11 12 15.5 16.5 11M4 20h16", History: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5l3 2",
  Updates: "M20 12a8 8 0 1 1-2.5-5.8M18 2.5v4h-4M12 8v5l3 2",
  Users: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M2.5 20c0-4 3-6 6.5-6s6.5 2 6.5 6M16 4.5a3.5 3.5 0 0 1 0 6.5M18 14.5c2 .8 3.5 2.6 3.5 5.5",
};
ICONS.Power = "M12 3v9M7 6a8 8 0 1 0 10 0";  // not a page

function icon(name) {
  const [svg, path] = ["svg", "path"].map((tag) => document.createElementNS("http://www.w3.org/2000/svg", tag));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

// Opens a page at the setting that is meant, and marks it.
function goTo(name, at) {
  go(name);
  lookAt = at || null;
  mark(true);
}

function mark(move = false) {
  const found = lookAt && [...app.querySelectorAll("[data-at]")].find((node) => node.dataset.at === lookAt);
  if (!found) return;
  found.classList.add("found");
  if (move) found.scrollIntoView({ block: "center" });
}

function go(name, back = false) {
  if (wantedText) endSearch();
  page = name;
  lookAt = null;
  everything = { Log: null, History: null };
  // So that the back button of the browser works, and a reload stays on the page.
  if (!back) history.pushState({ page, oneDevice, activityDevice }, "", `/#page=${encodeURIComponent(page)}`);
  refresh().catch(() => {});
  render();
  scrollTo(0, 0);
}

addEventListener("popstate", (e) => {
  if (!e.state || !e.state.page || !(session && session.user && live && draft)) return;
  ({ oneDevice, activityDevice } = e.state);
  go(e.state.page, true);
});

const calm = matchMedia("(prefers-reduced-motion: reduce)");
const toTop = h("button", { type: "button", className: "top", ariaLabel: "Back to top", hidden: true, onclick: () => scrollTo({ top: 0, behavior: calm.matches ? "auto" : "smooth" }) }, "Back to top");
document.body.append(toTop);
addEventListener("scroll", () => { toTop.hidden = scrollY < 600; }, { passive: true });

function toast(text) {
  const box = h("div", { className: "toast", role: "status" }, text);
  document.body.append(box);
  setTimeout(() => box.remove(), Math.max(4000, text.length * 70));
}

let shownView = [];  // what the page shows: its name, the device, and the draft behind the buttons

function render() {
  const typing = document.activeElement, focused = typing && typing.getAttribute("aria-label"), caret = typing && typing.type === "search" ? typing.selectionStart : null;
  if (!pages().includes(page)) page = "Dashboard";
  const main = h("main", { className: page === "Devices" && oneDevice ? "with-panel" : "" }, bar(), ...PAGES[page]().filter(Boolean));
  const frame = h("div", { className: "frame" },
    h("header", {}, h("strong", {}, "Firewall"), h("p", { className: "soft" }, `Signed in as ${session.user}`, session.role !== "Admin" && ` (${session.role}${canChange() ? "" : ", read only"})`),
      button("Sign out", async () => { await call("/api/logout", {}).catch(() => {}); stored.set("draft", null); start(); }, "plain"), lookButton(), session.role === "Admin" && powerButton()),
    h("div", { className: "side" }, h("div", { className: "rail" }, searchField(), h("nav", { ariaLabel: "Pages" }, pages().map((name) => h("button", { type: "button", onclick: () => go(name), ...(name === page ? { "aria-current": "page" } : {}) }, icon(name), name, name === "VPN" && vpnMark()))))),
    canChange() ? main : readOnly(main));
  app.querySelectorAll(".found").forEach((node) => node.classList.remove("found"));
  const old = app.firstElementChild, view = [page, activityDevice, draft];
  if (old && old.className === "frame" && view.every((part, n) => part === shownView[n])) patch(old, frame);
  else {
    app.replaceChildren(frame);
    if (view.slice(0, 2).some((part, n) => part !== shownView[n]) && !calm.matches) main.animate([{ opacity: 0, translate: "0 6px" }, {}], { duration: 160, easing: "ease-out" });
  }
  shownView = view;
  mark();
  if (typing && typing.isConnected && document.activeElement === typing) return;
  const again = focused && [...app.querySelectorAll("[aria-label]")].find((n) => n.getAttribute("aria-label") === focused);
  if (again) again.focus();
  if (again && caret !== null) again.setSelectionRange(caret, caret);
}

async function refresh(background = false) {
  const before = live && shownNow();
  live = await call("/api/overview", undefined, background);
  if (["Dashboard", "Devices", "Alerts"].includes(page) || page === "Activity" && session.role === "Admin") await fetchFigures(background);
  if (["Dashboard", "Alerts"].includes(page)) [events, leases] = await Promise.all([call("/api/events", undefined, background).catch(() => events), call("/api/leases", undefined, background).catch(() => leases)]);
  if (["Log", "Dashboard", "Alerts"].includes(page)) traffic = await call("/api/traffic", undefined, background).catch(() => traffic);
  if (page === "Ad blocking" || page === "Dashboard" && dnsFilter(active()).networks.length) blocked = await call("/api/filter", undefined, background).catch(() => blocked);
  if (page === "Blocked" && session.role === "Admin") {
    const kept = active().blocked;
    if (kept && TIMES[refusedRange][1] > kept.days * 24) refusedRange = "day";
    refused = kept ? await call("/api/blocked", { hours: TIMES[refusedRange][1] }, background).catch(() => refused) : null;
    if (active().block_page && active().block_page.https) certificate = await call("/api/block-certificate", undefined, background).catch(() => certificate);
  }
  if (canChange() || ["Dashboard", "Devices"].includes(page)) network = await call("/api/devices", undefined, background).catch(() => network);
  if (["Network services", "Alerts", "Backup"].includes(page)) reports = await call("/api/reports", undefined, background).catch(() => reports);
  if (page === "Network services" && active().guest_portal) guests = await call("/api/guests", undefined, background).catch(() => guests);
  if (page === "Network") pageCertificate = await call("/api/certificate", undefined, background).catch(() => pageCertificate);
  if (page === "Network" && active().routing) learned = await call("/api/routing", undefined, background).catch(() => learned);
  if (page === "NAT" && active().websites.length) certificates = await call("/api/websites", undefined, background).catch(() => certificates);
  if (active().pair) partner = await call("/api/pair", undefined, background).catch(() => partner);
  if (page === "Other firewalls" && active().other_firewalls.length) others = await call("/api/others", undefined, background).catch(() => others);
  if (page === "Intrusion prevention") threats = await call("/api/threats", undefined, background).catch(() => threats);
  if (page === "Objects" && draft && draft.address_lists.length) lists = await call("/api/lists", undefined, background).catch(() => lists);
  if (page === "Countries") places = await call("/api/countries", undefined, background).catch(() => places);
  if (["Network", "Devices"].includes(page) && draft && draft.vlans.length + draft.vlan_switches.length) await askVlans(background);
  if (["DHCP and DNS", "Network", "Devices", "VPN", "Ad blocking", "Objects", "Rules", "Templates", "Blocked", "Intrusion prevention", "Log"].includes(page)) leases = await call("/api/leases", undefined, background).catch(() => leases);
  if (live.config && (live.config.vpn || (live.config.vpn_services || []).length || (live.config.ipsec_sites || []).length || (live.config.openvpn_sites || []).length)) vpn = await call("/api/vpn", undefined, background).catch(() => vpn);
  if (page === "Users" && session.role === "Admin") users = await call("/api/users", undefined, background);
  if (page === "Updates") await fetchUpdates(background);
  if (page === "History") [audit, versions, older] = await Promise.all(["/api/audit", "/api/versions", "/api/programs"].map((path) => call(path, undefined, background)));
  deadline = Date.now() + (live.seconds_left || 0) * 1000;
  if (pendingSeen && !live.pending) {
    const mine = stored.get("confirm");
    if (mine && mine.keeps && live.confirmed !== mine.version) dialog("The change did not work", (close) => [h("p", {}, "The firewall could not start with it, so the old settings are back. The History page says why."), h("div", { className: "actions" }, button("Close", close, "main"))]);
    else if (mine && live.confirmed === mine.version) stored.set("done", { version: mine.version, before: live.previous });
    else if (mine) dialog("Your change was taken back", (close) => [h("p", {}, "With the new settings, this page did not reach the firewall in time, so the old settings are back. Nothing else was lost."), h("div", { className: "actions" }, button("Close", close, "main"))]);
    stored.set("confirm", null);
    renew = true;
  }
  if (renew) { draft = null; renew = false; }
  pendingSeen = live.pending;
  keepMine();
  if (!draft) draft = { ...clone(EMPTY), ...(canChange() && stored.get("draft") || active()) };
  followOthers();
  const { seconds_left: _, ...rest } = live;
  live = rest;
  // Redrawing would interrupt someone who is typing, has a menu open or reads the chart.
  const typing = document.activeElement, busy = background && !live.pending && typing.closest("main") && (typing.tagName === "SELECT" || (typing.tagName === "INPUT" && !["checkbox", "search"].includes(typing.type)));
  if (busy || background && !live.pending && app.querySelector(".chart:hover, .chart svg:focus, main details[open]")) return;
  if (!background || before !== shownNow()) render();
}

// Somebody else changed the settings: another person, or the firewall that this one takes settings from. The draft keeps only what was changed in it.
function followOthers() {
  if (live.pending) return;
  if (settled && live.confirmed > settled.version && !same(draft, active())) {
    const now = active();
    for (const key of Object.keys(now)) if (same(draft[key], settled.config[key])) draft[key] = now[key];
    if (canChange()) stored.set("draft", same(draft, now) ? null : draft);
  }
  settled = { version: live.confirmed, config: active() };
}

// Everything on the page that is worth drawing it again. The live figures draw themselves.
const shownNow = () => JSON.stringify([live, others, updates, network.map((d) => [d.address, d.name, d.system]), audit, traffic, leases, users, versions, vpn, vlanAnswers, blocked, guests, learned, threats, partner && { ...partner, seen: null }, reports, lists, refused, certificate, places, events, activity, dash && [dash.series.rows, dash.series.from, dash.speedtest, dash.devices, Boolean(dash.live)]]);

async function fetchFigures(background) {
  const on = active().activity, hours = (key) => ({ hours: TIMES[key][1] });
  if (on && page === "Activity" && TIMES[activityRange][1] > on.days * 24) activityRange = "day";
  if (page !== "Activity") dash = await call(`/api/dashboard/${dashRange}`, undefined, background).catch(() => dash);
  if (!on || session.role !== "Admin") activity = null;
  else activity = await call("/api/activity", page === "Activity" ? { ...hours(activityRange), device: activityDevice } : hours(page === "Dashboard" ? dashRange : "day"), background).catch(() => activity);
}

async function showLive() {
  const found = await call(`/api/dashboard/${dashRange}`, undefined, true), place = document.getElementById("now");
  if (page !== "Dashboard" || !dash || !place) return;
  dash.live = found.live;
  place.replaceChildren(liveNow());
}

let starts = 0;
async function start() {
  const turn = ++starts, [kind, code] = location.hash.slice(1).split("=");
  live = draft = settled = dash = activity = activityDevice = blocked = refused = null;
  printed = []; adminUntil = 0;
  if (kind === "confirm" && code) { session = null; return showConfirm(code); }
  if (kind === "page") page = Object.keys(PAGES).find((name) => encodeURIComponent(name) === code) || page;
  if (kind === "setup" && code) { session = null; return showSetup(code); }
  try {
    const found = await call("/api/session");
    if (turn !== starts) return;  // the link in the address bar changed meanwhile
    session = found;
    if (!session.user) return showLogin();
    await refresh();
  } catch (error) {
    gate("The firewall did not answer", h("p", { className: "error" }, error.message), button("Try again", start, "main"));
  }
}

setInterval(() => { const clock = document.getElementById("clock"); if (clock) clock.textContent = clockText(); }, 250);
let ticks = 0, asking = false;
setInterval(async () => {
  ticks += 1;
  if (asking || !(session && session.user && live)) return;
  if (!live.pending && !offline && ticks % 5 && !(page === "Updates" && updates && updates.running)) {
    if (page !== "Dashboard" || document.hidden) return;
    asking = true;
    await showLive().catch(() => {});
    asking = false;
    return;
  }
  const before = offline;
  asking = true;
  await refresh(true).catch(() => {});
  asking = false;
  if (session && session.user && live && draft && offline !== before) render();
}, 3000);
addEventListener("hashchange", () => { if (!location.hash.startsWith("#page=")) start(); });
start();
