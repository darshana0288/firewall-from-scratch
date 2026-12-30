"use strict";
const ZONES = ["WAN", "LAN", "DMZ", "MGMT"];
const ZONE_HELP = { WAN: "the internet", LAN: "your devices", DMZ: "public servers", MGMT: "admin access" };
const ACTIONS = { allow: "Allow", deny: "Block silently", reject: "Block and answer" };
const EMPTY = {
  version: 1, interfaces: {}, management: { zones: ["MGMT"], tcp_ports: [22, 443] }, addresses: [], address_groups: [],
  services: [], rules: [], outbound_nat: [], port_forwards: [], isolated: [],
  isolated_devices: [], guest_networks: [], interface_addresses: {},
  vlans: [], network_services: {}, reservations: [], dns_servers: [],
};
const app = document.getElementById("app");
let session = null, live = null, draft = null, audit = [], traffic = [], leases = [], filter = { zone: "", action: "" }, page = "Overview", deadline = 0, pendingSeen = null, offline = false, renew = false;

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

async function call(path, data, background = false) {
  const options = { headers: {}, signal: AbortSignal.timeout(background ? 5000 : 20000) };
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

/* ---------- signed out ---------- */

const OTP = { inputMode: "numeric", autocomplete: "one-time-code", maxLength: 7 };

function gate(title, ...content) {
  app.replaceChildren(h("div", { className: "gate" }, h("h1", {}, title), ...content));
}

function showLogin() {
  if (!session.has_admin) {
    return gate("Create the admin login", h("p", {}, "On the firewall, run this command and open the link it prints:"),
      h("pre", {}, "sudo fwctl setup-code"));
  }
  gate("Sign in to the firewall", form([
    field("User name", input("user", { autocomplete: "username" })),
    field("Password", input("password", { type: "password", autocomplete: "current-password" })),
    field("Phone code", input("otp", OTP), "The 6 digits from your authenticator app"),
  ], "Sign in", async (data) => {
    await call("/api/login", Object.fromEntries(data));
    await start();
  }));
}

async function showSetup(code) {
  let made;
  try { made = await call("/api/setup/start", { code }); } catch (error) {
    return gate("Create the admin login", h("p", { className: "error" }, error.message));
  }
  gate("Create the admin login",
    h("p", {}, "Scan this with an authenticator app on your phone, such as 1Password or Google Authenticator."),
    h("img", { src: made.qr, alt: "QR code for your authenticator app" }),
    h("details", {}, h("summary", {}, "Can't scan it?"), h("p", {}, "Type this key into the app: ", h("code", {}, made.secret))),
    form([
      field("User name", input("user", { autocomplete: "username", value: "admin" })),
      field("Password", input("password", { type: "password", autocomplete: "new-password" }), "At least 12 characters. Do not reuse another password"),
      field("Password again", input("again", { type: "password", autocomplete: "new-password" })),
      field("Phone code", input("otp", OTP), "The 6 digits the app shows now"),
    ], "Create login", async (data) => {
      if (data.get("password") !== data.get("again")) throw new Error("The two passwords are different.");
      await call("/api/setup/finish", { code, user: data.get("user"), password: data.get("password"), otp: data.get("otp") });
      history.replaceState(null, "", "/");
      await start();
    }));
}

// The browser may still hold a connection from before the change, or the addresses may still be changing. The second try is new.
async function keep(token) {
  try { return await call("/api/confirm", { token }); } catch {
    await new Promise((done) => setTimeout(done, 2000));
    return call("/api/confirm", { token });
  }
}

function showConfirm(token) {
  gate("Keep the new firewall rules?",
    h("p", {}, "This page loaded, so you can still reach the firewall. If you do nothing, the old rules come back."),
    form([], "Keep the new rules", async () => {
      const done = await keep(token);
      history.replaceState(null, "", "/");
      gate(`Version ${done.version} is saved`, h("p", {}, "The new rules stay, also after a restart."), button("Open the firewall", start, "main"));
    }));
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
    ["interfaces", "management", "addresses", "address_groups", "services", "isolated", "isolated_devices", "guest_networks", "interface_addresses"].some((key) => !same(old[key], draft[key]));
}

const words = (list, none) => list && list.length ? list.join(", ") : none;
const allAddresses = () => [...draft.addresses, ...draft.address_groups].map((a) => a.name);

function numberOr(text) {
  const value = text.trim();
  return /^[0-9]+$/.test(value) ? Number(value) : value;
}
const ports = (text) => text.split(",").map(numberOr).filter((p) => p !== "");

// Where a name is used, so it is not deleted from under a rule.
function usedBy(kind, name) {
  const places = [];
  if (kind === "services") draft.rules.forEach((r) => (r.services || []).includes(name) && places.push(`rule ${r.name}`));
  if (kind === "addresses" || kind === "address_groups") {
    draft.rules.forEach((r) => [...(r.source || []), ...(r.destination || [])].includes(name) && places.push(`rule ${r.name}`));
    draft.address_groups.forEach((g) => g.members.includes(name) && places.push(`group ${g.name}`));
    if (draft.isolated.includes(name)) places.push("isolated devices");
  }
  if (kind === "vlans" && draft.network_services[vlanPort(draft.vlans.find((v) => v.name === name))]) places.push("DHCP and DNS");
  return places;
}

// Everything that is set for a VLAN goes along when its port or number changes, and goes away with it.
const vlanPort = (v) => `${v.port}.${v.id}`;
function moveVlan(from, to = null) {
  for (const settings of [draft.interfaces, draft.interface_addresses, draft.network_services]) {
    if (to && from !== to && settings[from] !== undefined) settings[to] = settings[from];
    if (from !== to) delete settings[from];
  }
}

function rename(kind, from, to) {
  if (kind === "vlans") return;
  const swap = (list) => (list || []).map((name) => name === from ? to : name);
  for (const rule of draft.rules) {
    if (kind === "services" && rule.services) rule.services = swap(rule.services);
    if (kind !== "services" && rule.source) rule.source = swap(rule.source);
    if (kind !== "services" && rule.destination) rule.destination = swap(rule.destination);
  }
  if (kind !== "services") {
    draft.address_groups.forEach((group) => { group.members = swap(group.members); });
    draft.isolated = swap(draft.isolated);
  }
}

/* ---------- editing one item ---------- */

const NAME = { key: "name", label: "Name", hint: "Letters, digits, - and _. Start with a letter" };
const zone = (key, label, zones = ZONES) => ({ key, label, type: "select", options: () => zones.map((z) => [z, `${z}, ${ZONE_HELP[z]}`]) });
const KINDS = {
  rules: {
    title: "rule", fields: [NAME, zone("src_zone", "From"), zone("dst_zone", "To"),
      { key: "source", label: "Source devices", type: "multi", options: allAddresses, hint: "None ticked means any" },
      { key: "destination", label: "Destination devices", type: "multi", options: allAddresses, hint: "None ticked means any" },
      { key: "services", label: "Services", type: "multi", options: () => draft.services.map((s) => s.name), hint: "None ticked means any" },
      { key: "action", label: "What to do", type: "select", options: () => Object.entries(ACTIONS) },
      { key: "log", label: "Write matches to the log", type: "bool" },
      { key: "enabled", label: "Rule is on", type: "bool", initial: true }],
  },
  port_forwards: {
    title: "port forward", fields: [NAME,
      { key: "protocol", label: "Protocol", type: "select", options: () => [["tcp", "TCP"], ["udp", "UDP"]] },
      { key: "port", label: "Port on the internet side", type: "number" },
      zone("to_zone", "Send to zone", ["DMZ", "LAN"]),
      { key: "to_address", label: "Send to address", hint: "For example 10.2.0.10" },
      { key: "to_port", label: "Port on that device", type: "number", optional: true, hint: "Leave empty to use the same port" },
      { key: "log", label: "Write matches to the log", type: "bool" }],
  },
  outbound_nat: {
    title: "outbound translation", fields: [NAME, zone("src_zone", "Traffic from", ["LAN", "DMZ", "MGMT"]),
      { key: "snat_to", label: "Fixed internet address", optional: true, hint: "Leave empty to use the firewall's own address" }],
  },
  isolated_devices: {
    title: "isolated device", save: "Isolate", fields: [NAME, { key: "address", label: "IP address of the device", hint: "For example 10.1.0.50" }],
  },
  guest_networks: {
    title: "guest network", fields: [NAME, zone("zone", "Zone the guests are in", ["LAN", "DMZ", "MGMT"]),
      { key: "address", label: "Guest addresses", hint: "One device, a range or a network, such as 10.1.0.128/25" }],
  },
  reservations: {
    title: "device", fields: [{ ...NAME, hint: "Letters, digits and -. The device also answers to this name with .lan at the end" },
      { key: "mac", label: "Hardware (MAC) address", hint: "For example 00:15:5d:01:02:03" },
      { key: "address", label: "IP address it always gets", hint: "For example 192.168.50.20" }],
  },
  vlans: {
    title: "VLAN", fields: [{ ...NAME, hint: "For example guests or cameras" },
      { key: "port", label: "On port", type: "select", options: () => Object.keys(draft.interface_addresses).filter((p) => !draft.vlans.some((v) => vlanPort(v) === p)).sort().map((p) => [p, p]) },
      { key: "id", label: "VLAN number", type: "number", hint: "1 to 4094. Your switch must use the same number" }],
  },
  addresses: { title: "address", fields: [NAME, { key: "value", label: "Address", hint: "10.1.0.5, 10.1.0.0/24 or 10.1.0.5-10.1.0.20" }] },
  address_groups: { title: "group", fields: [NAME, { key: "members", label: "Members", type: "multi", options: () => draft.addresses.map((a) => a.name) }] },
  services: {
    title: "service", fields: [NAME,
      { key: "protocol", label: "Protocol", type: "select", options: () => [["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP (ping)"]] },
      { key: "ports", label: "Ports", type: "ports", hint: "For example 80, 443, 8000-8010. Leave empty for ICMP" }],
  },
};

function control(spec, value) {
  if (spec.type === "bool") return h("label", { className: "check" }, h("input", { type: "checkbox", name: spec.key, checked: value ?? spec.initial ?? false }), spec.label);
  if (spec.type === "multi") {
    const options = spec.options();
    return h("fieldset", {}, h("legend", {}, spec.label), h("div", { className: "choices" }, options.length
      ? options.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: spec.key, value: name, checked: (value || []).includes(name) }), name))
      : h("span", { className: "hint" }, "Nothing to choose yet. Add some on the Objects page")), spec.hint && h("span", { className: "hint" }, spec.hint));
  }
  if (spec.type === "select") return field(spec.label, h("select", { name: spec.key }, spec.options().map(([key, text]) => h("option", { value: key, selected: key === value }, text))));
  return field(spec.label, input(spec.key, { value: Array.isArray(value) ? value.join(", ") : value ?? "" }), spec.hint);
}

function read(spec, data) {
  if (spec.type === "bool") return data.has(spec.key);
  if (spec.type === "multi") return data.getAll(spec.key);
  const text = data.get(spec.key).trim();
  if (spec.optional && !text) return undefined;
  if (spec.type === "ports") return ports(text);
  return spec.type === "number" ? numberOr(text) : text;
}

function edit(kind, index = null, preset = {}) {
  const { title, fields } = KINDS[kind], old = index === null ? null : draft[kind][index];
  dialog(`${old ? "Edit" : "Add"} ${title}`, (close) => form(fields.map((spec) => control(spec, (old || preset)[spec.key])), "Save to draft", async (data) => {
    const item = {};
    for (const spec of fields) {
      const value = read(spec, data);
      if (value !== undefined) item[spec.key] = value;
    }
    const before = clone(draft);
    if (old) {
      draft[kind][index] = item;
      if (old.name !== item.name) rename(kind, old.name, item.name);
      if (kind === "vlans") moveVlan(vlanPort(old), vlanPort(item));
    } else draft[kind].push(item);
    // The firewall itself checks the draft, so the page cannot disagree with it.
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

function remove(kind, index) {
  const { name } = draft[kind][index], places = usedBy(kind, name);
  if (places.length) {
    return dialog(`${name} is in use`, (close) => [h("p", {}, `Remove it from ${places.join(", ")} first.`), h("div", { className: "actions" }, button("Close", close, "main"))]);
  }
  if (kind === "vlans") moveVlan(vlanPort(draft.vlans[index]));
  draft[kind].splice(index, 1);
  save();
}

function table(kind, columns, empty, ordered = false) {
  const items = draft[kind];
  if (!items.length) return h("p", { className: "soft" }, empty);
  const move = (index, by) => { items.splice(index + by, 0, items.splice(index, 1)[0]); save(); };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map(([title]) => h("th", {}, title)), h("th", {}))),
    h("tbody", {}, items.map((item, index) => h("tr", { className: item.enabled === false ? "off" : "" },
      columns.map(([, show]) => h("td", {}, show(item))),
      h("td", { className: "tools" },
        ordered && button("Up", () => move(index, -1), "plain", { disabled: index === 0, ariaLabel: `Move ${item.name} up` }),
        ordered && button("Down", () => move(index, 1), "plain", { disabled: index === items.length - 1, ariaLabel: `Move ${item.name} down` }),
        button("Edit", () => edit(kind, index), "plain", { ariaLabel: `Edit ${item.name}` }),
        button("Delete", () => remove(kind, index), "plain danger", { ariaLabel: `Delete ${item.name}` })))))));
}

/* ---------- addresses of the network ports ---------- */

const MODES = { "": "Set in Ubuntu", dhcp: "Automatic (DHCP)", static: "Fixed address" };
const planned = (config, name) => config.interface_addresses[name];

function showAddress(name) {
  const found = live.interfaces.find((i) => i.name === name), plan = planned(draft, name), mode = plan ? plan.mode : "";
  const waits = !same(plan, planned(active(), name));
  const now = waits ? (mode === "static" ? plan.address : "") : words(found && found.addresses, "None");
  return [now, now && h("br", {}), h("small", {}, MODES[mode] + (waits ? ", not applied yet" : ""))];
}

function editAddress(name) {
  const plan = planned(draft, name) || {}, found = live.interfaces.find((i) => i.name === name), wan = draft.interfaces[name] === "WAN";
  dialog(`Address of ${name}`, (close) => {
    const fixed = h("div", { className: "stack" },
      field("Address and network size", input("address", { value: plan.address || (found && found.addresses[0]) || "" }), "For example 192.168.50.1/24. Every port needs its own network"),
      wan && field("Gateway", input("gateway", { value: plan.gateway || "" }), "The router on the internet side. Your provider or router tells you"),
      wan && field("DNS servers", input("dns", { value: (plan.dns || []).join(", ") }), "For example 1.1.1.1, 9.9.9.9"));
    const show = (mode) => { fixed.hidden = mode !== "static"; };
    show(plan.mode || "");
    return form([
      field("How the port gets its address", h("select", { name: "mode", onchange: (e) => show(e.target.value) },
        Object.entries(MODES).map(([key, text]) => h("option", { value: key, selected: key === (plan.mode || "") }, text))),
      "“Set in Ubuntu” keeps what the files in /etc/netplan say"),
      fixed,
    ], "Save to draft", async (data) => {
      const before = clone(draft), mode = data.get("mode"), text = (key) => (data.get(key) || "").trim();
      if (!mode) delete draft.interface_addresses[name];
      else if (mode === "dhcp") draft.interface_addresses[name] = { mode };
      else {
        const servers = text("dns").split(",").map((s) => s.trim()).filter(Boolean);
        draft.interface_addresses[name] = { mode, address: text("address"), ...(text("gateway") && { gateway: text("gateway") }), ...(servers.length && { dns: servers }) };
      }
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
    }, close);
  });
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
      if (!data.get("mode")) delete draft.network_services[name];
      else draft.network_services[name] = data.get("mode") === "dhcp" ? { dhcp: { from: text("from"), to: text("to") } } : {};
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
    }, close);
  });
}

function leaseTable() {
  if (!leases.length) return h("p", { className: "soft" }, "No device has an address from the firewall yet.");
  const taken = (d) => draft.reservations.some((r) => r.mac.toLowerCase().replaceAll("-", ":") === d.mac || r.address === d.address);
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Name", "Address", "Hardware address", "Valid until", ""].map((t) => h("th", {}, t)))),
    h("tbody", {}, leases.map((d) => h("tr", {}, h("td", {}, d.name || "Unknown"), h("td", {}, d.address), h("td", {}, d.mac), h("td", {}, new Date(d.expires * 1000).toLocaleString()),
      h("td", { className: "tools" }, taken(d) ? "Fixed" : button("Always this address", () => edit("reservations", null, { name: d.name || `device-${d.address.split(".")[3]}`, mac: d.mac, address: d.address }), "plain", { ariaLabel: `Always give ${d.address} to this device` })))))));
}

// If the change gives the port behind this page another address, say where the page moves to.
function movesTo(config) {
  const mine = live.interfaces.find((i) => i.addresses.some((a) => a.split("/")[0] === location.hostname));
  if (!mine || same(planned(config, mine.name), planned(active(), mine.name))) return null;
  const plan = planned(config, mine.name), address = plan && plan.mode === "static" && plan.address.split("/")[0];
  return address === location.hostname ? null : { port: mine.name, address: address || null };
}
const newPage = (address) => `https://${address}${location.port && ":" + location.port}/`;

const part = (title, note, add, ...content) => h("section", {}, h("div", { className: "head" }, h("h2", {}, title), add), note && h("p", { className: "soft" }, note), ...content);

/* ---------- pages ---------- */

const interfacesIn = (z) => Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === z);

function crossing(from, to) {
  if (from === to && interfacesIn(from).length < 2) return h("span", { className: "none" }, "Same zone");
  if (!interfacesIn(from).length || !interfacesIn(to).length) return h("span", { className: "none" }, "Not connected");
  const allowed = draft.rules.filter((r) => r.enabled !== false && r.action === "allow" && r.src_zone === from && r.dst_zone === to).length;
  const guests = to === "WAN" ? draft.guest_networks.filter((g) => g.zone === from).length : 0;
  const forwards = from === "WAN" ? draft.port_forwards.filter((f) => f.to_zone === to).length : 0;
  const text = [allowed && `${allowed} allow ${allowed > 1 ? "rules" : "rule"}`, forwards && `${forwards} port ${forwards > 1 ? "forwards" : "forward"}`,
    guests && `${guests} guest ${guests > 1 ? "networks" : "network"}`].filter(Boolean).join(", ");
  return button(text || "Blocked", () => text ? go(allowed ? "Rules" : forwards ? "NAT" : "Templates") : edit("rules", null, { src_zone: from, dst_zone: to }),
    text ? "open" : "", { ariaLabel: `${from} to ${to}: ${text || "blocked. Add a rule"}` });
}

const count = (list, word) => `${list.length} ${word}${list.length === 1 ? "" : "s"}`;
const REASONS = { "*default": "No rule allows it", "*isolated": "Isolated device" };

function trafficTable(entries, empty, full = false) {
  if (!entries.length) return h("p", { className: "soft" }, empty);
  const place = (address, iface) => `${address}${draft.interfaces[iface] ? ` (${draft.interfaces[iface]})` : iface ? ` (${iface})` : " (this firewall)"}`;
  const canIsolate = (t) => full && ["LAN", "DMZ", "MGMT"].includes(draft.interfaces[t.in]) && !draft.isolated_devices.some((d) => d.address === t.source);
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Time", "Action", "From", "To", "Service", "Reason", ...(full ? [""] : [])].map((t) => h("th", {}, t)))),
    h("tbody", {}, entries.map((t) => h("tr", {},
      h("td", {}, new Date(t.time * 1000).toLocaleTimeString()), h("td", {}, h("span", { className: t.action }, t.action === "allow" ? "Allowed" : "Blocked")),
      h("td", {}, place(t.source, t.in)), h("td", {}, place(t.destination, t.out)), h("td", {}, t.protocol + (t.port ? ` ${t.port}` : "")),
      h("td", {}, REASONS[t.rule] || `Rule ${t.rule}`),
      full && h("td", { className: "tools" }, canIsolate(t) && button("Isolate", () => edit("isolated_devices", null, { name: `device-${t.source.replaceAll(".", "-")}`, address: t.source }), "plain danger", { ariaLabel: `Isolate ${t.source}` })))))));
}

/* ---------- backup ---------- */

async function download() {
  const problem = document.getElementById("backup-error");
  try {
    const file = new Blob([JSON.stringify(await call("/api/backup", {}), null, 2)], { type: "application/json" });
    const link = h("a", { href: URL.createObjectURL(file), download: `firewall-backup-${new Date().toISOString().slice(0, 10)}.json` });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  } catch (error) { problem.textContent = error.message; }
}

async function openBackup(input) {
  const problem = document.getElementById("restore-error");
  problem.textContent = "";
  try {
    let backup;
    try { backup = JSON.parse(await input.files[0].text()); } catch { throw new Error("This file is not a backup of this firewall"); }
    const { config } = await call("/api/backup/open", { backup });
    draft = { ...clone(EMPTY), ...config };
    page = "Overview";
    save();
  } catch (error) { problem.textContent = error.message; input.value = ""; }
}

const PAGES = {
  Overview() {
    const names = [...new Set([...live.interfaces.map((i) => i.name), ...draft.vlans.map(vlanPort), ...Object.keys(draft.interfaces)])].sort();
    const setZone = (name, value) => { if (value) draft.interfaces[name] = value; else delete draft.interfaces[name]; save(); };
    const setManaged = (z, on) => { draft.management.zones = ["LAN", "MGMT"].filter((x) => x === z ? on : draft.management.zones.includes(x)); save(); };
    return [
      h("h1", {}, "Who can reach what"),
      h("section", {},
        h("p", {}, "Read across: may a device in the zone on the left start a connection to the zone at the top? Everything is blocked until a rule allows it."),
        h("div", { className: "scroll" }, h("table", { className: "crossing" },
          h("thead", {}, h("tr", {}, h("td", {}), ZONES.map((z) => h("th", { scope: "col" }, `to ${z}`, h("small", {}, ZONE_HELP[z]))))),
          h("tbody", {}, ZONES.map((from) => h("tr", {}, h("th", { scope: "row" }, `from ${from}`), ZONES.map((to) => h("td", {}, crossing(from, to)))))))),
        h("p", { className: "soft" }, "IPv6: blocked. Devices on the same network talk to each other directly, so the firewall cannot block that traffic.")),
      h("p", {}, `${live.confirmed ? `Version ${live.confirmed} is saved` : "No version is saved yet"}. ${count(draft.rules, "rule")}, ${count(draft.port_forwards, "port forward")}, ` +
        `${count(draft.isolated_devices, "isolated device")}, ${count(draft.guest_networks, "guest network")}.`),
      live.warnings.length > 0 && part("Warnings", null, null, live.warnings.map((text) => h("p", { className: "error" }, text))),
      part("Recently blocked", null, button("Open the log", () => go("Log")), trafficTable(traffic.filter((t) => t.action !== "allow").slice(0, 5), "Nothing was blocked since the last start.")),
      part("Interfaces", "Choose which zone each network port belongs to, and give it an address. A port without a zone is blocked.", null,
        h("div", { className: "scroll" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Interface", "Status", "Address", "Zone"].map((t) => h("th", {}, t)))),
          h("tbody", {}, names.map((name) => {
            const found = live.interfaces.find((i) => i.name === name);
            const vlan = draft.vlans.find((v) => vlanPort(v) === name);
            return h("tr", {}, h("td", {}, name, vlan && [h("br", {}), h("small", {}, `VLAN ${vlan.name}`)]), h("td", {}, found ? (found.up ? "Connected" : "Down") : vlan ? "Not applied yet" : "Missing"), h("td", { className: "address" }, h("div", {}, showAddress(name)),
              draft.interfaces[name] && button("Change", () => editAddress(name), "plain", { ariaLabel: `Change the address of ${name}` })),
              h("td", {}, h("select", { ariaLabel: `Zone of ${name}`, onchange: (e) => setZone(name, e.target.value) },
                h("option", { value: "" }, "No zone"), ZONES.map((z) => h("option", { value: z, selected: draft.interfaces[name] === z }, z)))));
          }))))),
      part("VLANs", "A VLAN is a separate network on the same cable. Your switch or access point puts devices in it by its number. Give it a zone and an address above. Devices in different VLANs reach each other only if a rule allows it, also within one zone.",
        Object.keys(draft.interface_addresses).length > 0 && button("Add VLAN", () => edit("vlans")),
        table("vlans", [["Name", (v) => v.name], ["Port", (v) => v.port], ["Number", (v) => v.id], ["Interface", vlanPort]],
          Object.keys(draft.interface_addresses).length ? "No VLANs." : "To add one, first give a port a fixed or automatic address above.")),
      part("Access to the firewall itself", "Keep port 443 open for this page. SSH uses 22 and Cockpit uses 9090.", null,
        h("div", { className: "choices" }, ["LAN", "MGMT"].map((z) => h("label", { className: "check" },
          h("input", { type: "checkbox", checked: draft.management.zones.includes(z), onchange: (e) => setManaged(z, e.target.checked) }), `Allow from ${z}`))),
        field("Open ports", input("ports", { value: draft.management.tcp_ports.join(", "), onchange: (e) => { draft.management.tcp_ports = ports(e.target.value); save(); } }))),
    ];
  },
  Rules: () => [
    h("div", { className: "head" }, h("h1", {}, "Rules"), button("Add rule", () => edit("rules"), "main")),
    h("section", {}, h("p", { className: "soft" }, "The first rule that matches decides. Traffic that matches no rule is blocked."),
      table("rules", [
        ["Name", (r) => r.name], ["Direction", (r) => `${r.src_zone} to ${r.dst_zone}`], ["Source", (r) => words(r.source, "Any")],
        ["Destination", (r) => words(r.destination, "Any")], ["Services", (r) => words(r.services, "Any")],
        ["Action", (r) => h("span", { className: r.action }, ACTIONS[r.action] + (r.enabled === false ? " (off)" : ""))],
      ], "No rules yet, so nothing passes between zones. Add a rule to allow something.", true)),
  ],
  NAT: () => [
    h("h1", {}, "NAT"),
    part("Port forwards", "Let people on the internet reach one port on one of your servers.", button("Add port forward", () => edit("port_forwards"), "main"),
      table("port_forwards", [["Name", (f) => f.name], ["Internet port", (f) => `${f.port} ${f.protocol.toUpperCase()}`],
        ["Goes to", (f) => `${f.to_address}:${f.to_port || f.port}`], ["Zone", (f) => f.to_zone]], "No port forwards. Nothing inside can be reached from the internet.")),
    part("Outbound translation", "Devices in a zone share the firewall's internet address. A rule must still allow the traffic.", button("Add outbound translation", () => edit("outbound_nat")),
      table("outbound_nat", [["Name", (n) => n.name], ["Traffic from", (n) => n.src_zone], ["Appears as", (n) => n.snat_to || "The firewall's address"]], "None yet. A LAN with private addresses needs this to reach the internet.")),
  ],
  Objects: () => [
    h("h1", {}, "Objects"),
    part("Addresses", "Give devices and networks a name, then use the name in rules.", button("Add address", () => edit("addresses"), "main"),
      table("addresses", [["Name", (a) => a.name], ["Address", (a) => a.value]], "No addresses yet.")),
    part("Groups", null, button("Add group", () => edit("address_groups")), table("address_groups", [["Name", (g) => g.name], ["Members", (g) => words(g.members, "None")]], "No groups yet.")),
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
          })))) : h("p", { className: "soft" }, "No port is in LAN, DMZ or MGMT yet. Choose zones on the Overview page.")),
      part("Devices with an address from the firewall", null, null, leaseTable()),
      part("Devices that always get the same address", "Use this for printers, servers and devices you make rules for. A device takes its new address when it reconnects.", button("Add device", () => edit("reservations"), "main"),
        table("reservations", [["Name", (r) => r.name], ["Hardware address", (r) => r.mac], ["Address", (r) => r.address]], "None yet.")),
      part("Where the firewall looks up names", null, null,
        field("DNS servers", input("dns_servers", { value: draft.dns_servers.join(", "), onchange: (e) => { draft.dns_servers = e.target.value.split(",").map((s) => s.trim()).filter(Boolean); save(); } }),
          "For example 1.1.1.1, 9.9.9.9. Leave empty to use the ones your internet connection gives")),
    ];
  },
  Templates: () => [
    h("h1", {}, "Templates"),
    part("Isolate a device", "Cuts the device off from every other zone, the internet and this firewall, also for connections that are already open. It can still reach devices on its own network, because that traffic does not pass through the firewall. A device that changes its IP address escapes.",
      button("Isolate a device", () => edit("isolated_devices"), "main"),
      table("isolated_devices", [["Name", (d) => d.name], ["Address", (d) => d.address]], "No device is isolated.")),
    part("Guest: internet only", "These devices can reach the internet, but not your other zones or this firewall. They can use DNS and DHCP from this firewall if you turned them on. Otherwise they need a DNS server on the internet, such as 1.1.1.1.",
      button("Add guest network", () => edit("guest_networks")),
      table("guest_networks", [["Name", (g) => g.name], ["Zone", (g) => g.zone], ["Addresses", (g) => g.address]], "No guest networks.")),
  ],
  Log() {
    const zones = (t) => [draft.interfaces[t.in], draft.interfaces[t.out]];
    const shown = traffic.filter((t) => (!filter.zone || zones(t).includes(filter.zone)) && (!filter.action || (t.action === "allow") === (filter.action === "allow")));
    const pick = (key, label, options) => field(label, h("select", { ariaLabel: label, onchange: (e) => { filter[key] = e.target.value; render(); } },
      options.map(([value, text]) => h("option", { value, selected: filter[key] === value }, text))));
    return [
      h("h1", {}, "Log"),
      h("section", {},
        h("p", { className: "soft" }, "Recent traffic since the last start. Blocked traffic is listed, except announcements that devices send to everyone and IPv6. To list allowed traffic, turn on “Write matches to the log” in a rule. During a flood, only some packets are listed."),
        h("div", { className: "filters" }, pick("zone", "Zone", [["", "All zones"], ...ZONES.map((z) => [z, z])]),
          pick("action", "Action", [["", "Allowed and blocked"], ["allow", "Allowed"], ["deny", "Blocked"]])),
        trafficTable(shown, traffic.length ? "Nothing matches this filter." : "Nothing was logged since the last start.", true)),
    ];
  },
  Backup: () => [
    h("h1", {}, "Backup"),
    part("Save a backup", "The file holds your zones, rules, NAT, objects and templates. It does not hold your password, phone code or certificate.", null,
      h("div", {}, button("Download backup", download, "main")), h("p", { className: "error", id: "backup-error", role: "alert" })),
    part("Restore a backup", "The file opens as a draft. Nothing changes until you review and apply it.", null,
      field("Backup file", h("input", { type: "file", accept: ".json", onchange: (e) => openBackup(e.target) })), h("p", { className: "error", id: "restore-error", role: "alert" })),
  ],
  History: () => [
    h("div", { className: "head" }, h("h1", {}, "History"),
      live.previous && !live.pending && button(`Bring back version ${live.previous}`, () => dialog(`Bring back version ${live.previous}?`, (close) => form(
        h("p", {}, "It replaces the current rules and ends open connections. You then have 90 seconds to confirm."), "Bring it back",
        async () => { const result = await call("/api/restore", { version: live.previous }); close(); await waiting(result); }, close)))),
    h("section", {}, h("p", { className: "soft" }, live.confirmed ? `Version ${live.confirmed} is saved and loads at every start.` : "No version is saved yet."),
      h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Time", "Event", "User", "From", "Details"].map((t) => h("th", {}, t)))),
        h("tbody", {}, audit.map((e) => h("tr", {}, h("td", {}, new Date(e.time * 1000).toLocaleString()), h("td", {}, e.event), h("td", {}, e.user), h("td", {}, e.source), h("td", {}, e.detail))))))),
  ],
};

/* ---------- applying a change ---------- */

// The change may have cut this page off, so show the countdown before asking the firewall anything else.
async function waiting(result, config, move = null) {
  stored.set("confirm", { version: result.version, token: result.token, move });
  stored.set("draft", null);
  if (config) draft = clone(config);
  renew = true;
  live.pending = pendingSeen = result.version;
  deadline = Date.now() + result.seconds * 1000;
  render();
  await refresh(true).catch(render);
}

async function review() {
  let preview;
  try { preview = await call("/api/preview", { config: draft }); } catch (error) {
    return dialog("This draft has a problem", (close) => [h("p", { className: "error" }, error.message), h("div", { className: "actions" }, button("Close", close, "main"))]);
  }
  const move = movesTo(draft);
  dialog("Apply this change?", (close) => form([
    move && h("p", { className: "notice" }, move.address
      ? `This page moves to ${newPage(move.address)}. After you apply, use the link that appears to open it there and keep the change. Your browser shows its certificate warning again, because the address is new to it.`
      : `This changes the address of ${move.port}, which this page uses. If the page does not come back, the old address returns after 90 seconds.`),
    h("p", {}, "The new rules start at once. You then have 90 seconds to confirm that you can still reach the firewall. Otherwise the old rules come back."),
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "end", checked: takesAccessAway() }), "End existing connections. Others may see a brief interruption"),
    h("details", {}, h("summary", {}, "Show the generated nftables rules"), h("pre", {}, preview.rules)),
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
    const move = mine && mine.version === live.pending && mine.move && mine.move.address;
    return h("div", { className: "bar waiting", role: "status" },
      h("span", { className: "clock", id: "clock" }, clockText()),
      h("p", {}, move ? `The firewall moves to ${newPage(move)}. Open it there to keep the change, or the old address comes back when the time is up.`
        : offline ? "The firewall does not answer. If your change cut you off, wait: the old rules come back when the time is up, and this page continues by itself."
        : mine && mine.version === live.pending
        ? `Version ${live.pending} is running. Keep it, or the old rules come back when the time is up.`
        : `Version ${live.pending} is waiting for a confirm from where it was started.`),
      problem,
      button("Undo now", run(() => call("/api/cancel", {}))),
      move ? h("a", { className: "main", href: `${newPage(move)}#confirm=${mine.token}`, target: "_blank", rel: "noopener" }, "Open the new address")
        : mine && mine.version === live.pending && button("Keep these rules", run(() => keep(mine.token)), "main"));
  }
  if (offline) return h("div", { className: "bar waiting", role: "status" }, h("p", {}, "The firewall does not answer. This page shows old information and keeps trying."));
  if (!isChanged()) return null;
  return h("div", { className: "bar" }, h("p", {}, "You have changes that are not applied yet."),
    button("Discard", () => { draft = active(); save(); }), button("Review and apply", review, "main"));
}

function clockText() {
  const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

/* ---------- frame ---------- */

function go(name) { page = name; if (["History", "Log", "Overview", "DHCP and DNS"].includes(name)) refresh().catch(() => {}); render(); scrollTo(0, 0); }

function render() {
  const focused = document.activeElement && document.activeElement.getAttribute("aria-label");
  app.replaceChildren(h("div", { className: "frame" },
    h("nav", { ariaLabel: "Pages" }, h("strong", {}, "Firewall"),
      Object.keys(PAGES).map((name) => h("button", { type: "button", onclick: () => go(name), ...(name === page ? { "aria-current": "page" } : {}) }, name)),
      h("div", { className: "who" }, h("p", { className: "soft" }, `Signed in as ${session.user}`),
        button("Sign out", async () => { await call("/api/logout", {}).catch(() => {}); stored.set("draft", null); start(); }, "plain"))),
    h("main", {}, bar(), ...PAGES[page]().filter(Boolean))));
  if (focused) [...app.querySelectorAll("[aria-label]")].find((n) => n.getAttribute("aria-label") === focused)?.focus();
}

async function refresh(background = false) {
  const before = live && JSON.stringify([live, audit, traffic, leases]);
  live = await call("/api/overview", undefined, background);
  if (page === "Log" || page === "Overview") traffic = await call("/api/traffic", undefined, background).catch(() => traffic);
  if (page === "DHCP and DNS") leases = await call("/api/leases", undefined, background).catch(() => leases);
  if (page === "History") audit = await call("/api/audit", undefined, background);
  deadline = Date.now() + (live.seconds_left || 0) * 1000;
  if (pendingSeen && !live.pending) { stored.set("confirm", null); renew = true; }
  if (renew) { draft = null; renew = false; }
  pendingSeen = live.pending;
  if (!draft) draft = { ...clone(EMPTY), ...(stored.get("draft") || active()) };
  const { seconds_left: _, ...rest } = live;
  live = rest;
  // Redrawing would interrupt someone who is typing or has a menu open.
  if (!background || before !== JSON.stringify([live, audit, traffic, leases])) render();
}

let starts = 0;
async function start() {
  const turn = ++starts, [kind, code] = location.hash.slice(1).split("=");
  live = draft = null;
  if (kind === "confirm" && code) { session = null; return showConfirm(code); }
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
  if (asking || !(session && session.user && live && (live.pending || offline || ticks % 5 === 0))) return;
  const before = offline;
  asking = true;
  await refresh(true).catch(() => {});
  asking = false;
  if (session && session.user && live && draft && offline !== before) render();
}, 3000);
addEventListener("hashchange", start);
start();
