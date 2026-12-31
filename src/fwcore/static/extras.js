"use strict";
/* The speed of the internet line, address lists, names on the internet, time, finding devices, and notices. */

const unapplied = (key, name) => !same(name === undefined ? draft[key] : (draft[key] || {})[name], name === undefined ? active()[key] : (active()[key] || {})[name]) && h("small", { className: "soft" }, "not applied yet");
const wanPorts = () => Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === "WAN").sort();
const DNS_PROVIDERS = { duckdns: "DuckDNS", cloudflare: "Cloudflare", noip: "No-IP", dynv6: "dynv6", dyndns: "Dyn", ovh: "OVH" };
const NOTICE_KINDS = { email: "Email", telegram: "Telegram", pushover: "Pushover", webhook: "Web address, such as Slack, Discord or Teams" };
const NOTICE_EVENTS = { internet: "The internet is gone or back", device: "A new device is in the network", machine: "The firewall machine is too hot", attack: "Intrusion protection found something serious", firewall: "Another firewall does not answer, or answers again" };
const KNOWN_LISTS = { "https://www.spamhaus.org/drop/drop.txt": "Spamhaus DROP: networks of criminals", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt": "Feodo Tracker: servers that control malware", "https://lists.blocklist.de/lists/all.txt": "blocklist.de: machines that attacked others lately", "https://check.torproject.org/torbulkexitlist": "Tor exit addresses" };
let reports = {}, lists = {}, guests = [], learned = { neighbors: [], routes: [] };

// The last word of the service about an entry.
function reportOf(name) {
  const found = reports[name];
  if (!found) return "";
  return h("span", { className: found.ok ? "" : "deny" }, found.ok ? found.text : `Did not work: ${found.text}`, h("br", {}), h("small", {}, new Date(found.time * 1000).toLocaleString()));
}

/* ---------- the internet line ---------- */

function editLine(port) {
  const old = draft.line_speeds[port] || {}, tested = dash && dash.speedtest;
  dialog(`Speed of the line on ${port}`, (close) => form([
    h("p", {}, "Enter a little less than the line can do, about 90%. The firewall then decides who waits, and not the modem."),
    field("Download, in Mbit/s", input("down", { value: old.down ?? (tested ? Math.floor(tested.down / 1e6 * 0.9) : "") })),
    field("Upload, in Mbit/s", input("up", { value: old.up ?? (tested ? Math.floor(tested.up / 1e6 * 0.9) : "") }), "The button on the Dashboard measures both"),
  ], "Save to draft", async (data) => {
    const before = clone(draft), [down, up] = ["down", "up"].map((key) => read({ key, type: "decimal" }, data));
    draft.line_speeds = { ...draft.line_speeds, [port]: { down, up } };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

const lineParts = () => wanPorts().length > 0 && [
  part("Speed of the internet line", "Calls, games and pages stay quick while somebody downloads or uploads something big, and all devices get a fair share. For this, the firewall must know how fast the line is. Turn it off if you want to measure the full speed of the line.", null,
    simpleTable(["Port", "Download", "Upload", ""], wanPorts().map((port) => {
      const line = draft.line_speeds[port];
      return [port, line ? `${line.down} Mbit/s` : "Off", [line ? `${line.up} Mbit/s ` : "", unapplied("line_speeds", port)], [button(line ? "Change" : "Turn on", () => editLine(port), "plain", { ariaLabel: `Speed of the line on ${port}` }),
        line && button("Turn off", () => { const { [port]: _, ...rest } = draft.line_speeds; draft.line_speeds = rest; save(); }, "plain danger", { ariaLabel: `Do not limit the line on ${port}` })]];
    }), "")),
  (Object.keys(draft.line_speeds).length > 0 || draft.priorities.length > 0) && part("What goes first", "For uploads, when the line is full. Video calls and games go first, backups go last. The first match from the top counts.",
    button("Add", () => edit("priorities"), "", { ariaLabel: "Add a priority" }),
    table("priorities", [["Name", (p) => p.name], ["Devices", (p) => shownDevices(p.devices, "All")], ["Services", (p) => words(p.services, "All")], ["Place", (p) => p.level === "last" ? "Goes last" : "Goes first"]], "Nothing yet. All devices share the line equally.", true),
    !Object.keys(draft.line_speeds).length && h("p", { className: "notice" }, "This does nothing until the speed of the line is set above.")),
];

/* ---------- IPv6 ---------- */

function editIpv6(wans) {
  const old = draft.ipv6 || {};
  dialog("IPv6", (close) => {
    const fixed = h("div", { className: "stack" }, field("Address and size", input("address", { value: old.address || "" }), "The address of the firewall on the internet side, for example 2001:db8:1::2/64"),
      field("Gateway", input("gateway", { value: old.gateway || "" })), field("Prefix for your networks", input("prefix", { value: old.prefix || "" }), "Often a /48 or /56. Every network gets a part of it"));
    const show = (mode) => { fixed.hidden = mode !== "fixed"; };
    show(old.address ? "fixed" : "");
    return form([
      field("Internet port", h("select", { name: "port" }, wans.map((name) => h("option", { value: name, selected: name === old.port }, name)))),
      field("How it gets its addresses", h("select", { name: "mode", onchange: (e) => show(e.target.value) }, h("option", { value: "" }, "Automatic, from the provider"), h("option", { value: "fixed", selected: Boolean(old.address) }, "Fixed, as the provider wrote them")), "Automatic fits most internet connections"),
      fixed,
    ], "Save to draft", async (data) => {
      const before = clone(draft), text = (key) => data.get(key).trim();
      if (data.get("mode") && !(text("address") && text("gateway") && text("prefix"))) throw new Error("Enter the address, the gateway and the prefix. Your provider wrote them down for you. If not, “Automatic” is right.");
      const inside = Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === "LAN" && (planned(draft, name) || {}).mode === "static").sort();
      draft.ipv6 = { port: data.get("port"), networks: old.port ? draft.ipv6.networks : inside, openings: old.openings || [], nat64: old.nat64 || [], ...(data.get("mode") && { address: text("address"), gateway: text("gateway"), prefix: text("prefix") }) };
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
    }, close);
  });
}

// Why a network has to stay on IPv4. The same words as in ipv6.py.
const onIpv4 = (name) => draft.network_templates.some((t) => (t.networks || []).includes(name)) ? "Stays on IPv4, because it has a network template" : draft.limits.some((l) => (l.networks || []).includes(name)) ? "Stays on IPv4, because it has a speed limit" : draft.guest_portal && draft.guest_portal.networks.includes(name) ? "Stays on IPv4, because it has a sign-in page for guests" : "";

function withoutIpv4(name, running) {
  if (!draft.network_services[name]) return "Turn on DNS for this network first";
  if (!(draft.ipv6.nat64 || []).includes(name)) return "";
  const why = running && (live.not_translated || {})[name];
  return !running ? "Not applied yet" : why ? `Not possible now, because ${why}` : "On";
}

function ipv6Part(wans) {
  const now = draft.ipv6, names = Object.keys(draft.interfaces).filter((name) => ["LAN", "DMZ", "MGMT"].includes(draft.interfaces[name]) && (planned(draft, name) || {}).mode === "static").sort();
  const running = now && same(now, active().ipv6), received = (name) => ((live.interfaces.find((i) => i.name === name) || {}).ipv6 || []).join(", ");
  const note = (name) => !now.networks.includes(name) ? "" : onIpv4(name) || (running ? received(name) || "No addresses yet" : "Not applied yet");
  return part("IPv6", "The newer kind of internet addresses. Your networks reach the internet with it, and nobody on the internet can start a connection to them unless you open a port. Your rules for whole networks count for it too. A device with rules or limits of its own stays on IPv4, so that nothing gets around them.",
    h("div", { className: "choices" }, button(now ? "Change" : "Turn on", () => editIpv6(wans), now ? "" : "main", { ariaLabel: now ? "Change IPv6" : "Turn on IPv6" }), now && button("Turn off", () => { draft.ipv6 = null; save(); }, "danger", { ariaLabel: "Turn off IPv6" })),
    !now ? h("p", { className: "soft" }, "Off. All IPv6 is blocked, and your devices use IPv4.", unapplied("ipv6") && " This is not applied yet.") : [
      simpleTable(["Internet port", "How", "Address"], [[now.port, now.address ? "Fixed" : "Automatic", running ? received(now.port) || h("span", { className: "deny" }, "None yet. Not every provider offers IPv6.") : [now.address || "", " ", h("small", { className: "soft" }, "not applied yet")]]], ""),
      names.length ? h("div", { className: "options" }, names.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `IPv6 on ${name}`, checked: now.networks.includes(name), onchange: (e) => { if (e.target.checked) draft.ipv6 = { ...draft.ipv6, networks: toggled(draft.ipv6.networks, name, true).sort() }; else networkOff("ipv6", name); save(); } }),
        h("span", {}, networkName(name), h("br", {}), h("small", { className: "soft" }, note(name)))))) : h("p", { className: "soft" }, "First give a network a fixed address below."),
      now.networks.length > 0 && [h("h3", {}, "Devices without IPv4"),
        h("p", { className: "soft" }, "Many servers on the internet still have only IPv4. In the networks you tick, a device that has only IPv6 reaches them too: the firewall translates (NAT64 and DNS64), and your rules for IPv4 count. Devices with IPv4 go on as before. To run a network without IPv4, also turn DHCP off there, but leave DNS on."),
        h("div", { className: "options" }, now.networks.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `Devices without IPv4 on ${name}`, checked: (now.nat64 || []).includes(name), disabled: !draft.network_services[name] && !(now.nat64 || []).includes(name), onchange: (e) => { draft.ipv6 = { ...draft.ipv6, nat64: toggled(draft.ipv6.nat64 || [], name, e.target.checked).sort() }; save(); } }),
          h("span", {}, networkName(name), h("br", {}), h("small", { className: "soft" }, withoutIpv4(name, running)))))),
        h("h3", {}, "Open to the internet"),
        simpleTable(["Name", "Device", "Port", ""], (now.openings || []).map((o) => [o.name, [o.device, h("br", {}), h("small", {}, networkName(o.network))], `${o.port} ${o.protocol.toUpperCase()}`,
          [button("Edit", () => editOpening(o.name), "plain", { ariaLabel: `Edit ${o.name}` }), button("Delete", () => { draft.ipv6 = { ...draft.ipv6, openings: draft.ipv6.openings.filter((other) => other.name !== o.name) }; save(); }, "plain danger", { ariaLabel: `Delete ${o.name}` })]]), "Nothing. Nobody on the internet can start a connection to your devices with IPv6."),
        h("div", {}, button("Open a port", () => editOpening(), "", { ariaLabel: "Open a port with IPv6" }))],
    ]);
}

// With IPv6, a server has an address of its own on the internet, so there is nothing to forward, only to allow.
function editOpening(name) {
  const old = (draft.ipv6.openings || []).find((o) => o.name === name) || { name: "", network: draft.ipv6.networks[0], device: "", protocol: "tcp", port: "" };
  dialog(name ? `Edit ${name}` : "Open a port with IPv6", (close) => form([
    field("Name", input("name", { value: old.name }), "For example web-server"),
    field("Network of the device", h("select", { name: "network" }, draft.ipv6.networks.map((n) => h("option", { value: n, selected: n === old.network }, networkName(n))))),
    field("IPv6 address of the device", input("device", { value: old.device }), "The one that stays: on Windows not the “temporary” one. Only the last four blocks count, so it still works when your provider changes the first ones"),
    field("Protocol", h("select", { name: "protocol" }, [["tcp", "TCP"], ["udp", "UDP"]].map(([key, text]) => h("option", { value: key, selected: old.protocol === key }, text)))),
    field("Port", input("port", { value: old.port }), "For example 443 for a web server"),
    h("p", { className: "soft" }, "The device must be allowed to use IPv6. One with rules or limits of its own stays on IPv4, and cannot answer."),
  ], "Save to draft", async (data) => {
    const before = clone(draft), next = { name: data.get("name").trim(), network: data.get("network"), device: data.get("device").trim(), protocol: data.get("protocol"), port: numberOr(data.get("port").trim()) }, all = draft.ipv6.openings || [];
    draft.ipv6 = { ...draft.ipv6, openings: name ? all.map((o) => o.name === name ? next : o) : [...all, next] };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

function guardPart() {
  const now = () => ({ private: false, spoofed: false, ...draft.wan_guard });
  const set = (key, on) => { const next = { ...now(), [key]: on }; draft.wan_guard = next.private || next.spoofed ? next : null; save(); };
  const behind = live.interfaces.some((i) => draft.interfaces[i.name] === "WAN" && i.addresses.some(privateNet));
  return part("Protection of the internet ports", "Connections from the internet are blocked anyway, unless a port forward or a rule allows them. This also stops senders with a false address there.", null,
    h("div", { className: "options" }, [["spoofed", "Block senders that use an address of your own networks", "Nobody on the internet has one"], ["private", "Block senders with private and reserved addresses", "Not for a firewall behind another router, whose devices should reach it"]].map(([key, title, note]) => h("label", { className: "check" },
      h("input", { type: "checkbox", ariaLabel: title, checked: now()[key], onchange: (e) => set(key, e.target.checked) }), h("span", {}, title, h("br", {}), h("small", { className: "soft" }, note))))),
    now().private && behind && h("p", { className: "notice" }, "Your internet port has a private address, so another router is in front of this firewall. Devices next to that router can then no longer reach your port forwards or the VPN."), unapplied("wan_guard"));
}

// How much of the traffic uses the second port while both work.
const shareField = () => draft.failover && field("Use both at the same time", h("select", { ariaLabel: "Share of the backup port", onchange: (e) => { const { share: _, ...rest } = draft.failover; draft.failover = { ...rest, ...(Number(e.target.value) && { share: Number(e.target.value) }) }; save(); } },
  [...new Set([0, 10, 20, 30, 40, 50, 60, 70, 80, 90, draft.failover.share || 0])].sort((a, b) => a - b).map((n) => h("option", { value: n, selected: (draft.failover.share || 0) === n }, n ? `${100 - n}% main, ${n}% ${draft.failover.backup}` : "No, only when the main one fails"))),
"New connections are spread. One device always reaches one site through the same port");

/* ---------- NAT and objects ---------- */

const natParts = () => [
  h("label", { className: "check" }, h("input", { type: "checkbox", checked: draft.nat_reflection, onchange: (e) => { draft.nat_reflection = e.target.checked; save(); } }), "Port forwards also work from inside, with your internet address", unapplied("nat_reflection")),
];
const oneToOnePart = () => part("1:1 NAT", "Gives one device a public address of its own, in both directions. For providers that give you more than one address. A rule from WAN must still allow what may come in, with the device as the destination.",
  wanPorts().length > 0 && button("Add 1:1 NAT", () => edit("one_to_one")),
  table("one_to_one", [["Name", (n) => n.name], ["Public address", (n) => n.public], ["Port", (n) => n.port], ["Device", (n) => shownDevice(n.address)]], "None. Most connections have only one address, and use port forwards."));

function listCell(entry) {
  const found = lists[entry.name];
  if (!active().address_lists.some((l) => same(l, entry))) return "Not applied yet";
  if (!found || !found.updated && !found.problem) return "Downloading now";
  return [found.updated ? `${found.entries.toLocaleString()} entries, ${new Date(found.updated * 1000).toLocaleString()}` : "", found.problem && [found.updated > 0 && h("br", {}), h("span", { className: "deny" }, `Could not be downloaded: ${found.problem}`)]];
}
const addressListPart = () => part("Address lists", "Lists of addresses from the internet, for example of known attackers. The firewall downloads them every day. Use them in rules like a group, as the source or destination.", button("Add address list", () => edit("address_lists")),
  table("address_lists", [["Name", (l) => l.name], ["From", (l) => KNOWN_LISTS[l.url] || l.url], ["Status", listCell]], "No address lists."));

/* ---------- DNS ---------- */

const namePart = () => part("Your own names", "Give a server or printer in your network a name that all your devices understand, for example nas or cloud.home.lan. It also works in place of a name on the internet.", button("Add name", () => edit("dns_names")),
  takenNote("names"), table("dns_names", [["Name", (n) => n.name], ["Address", (n) => shownDevice(n.address)], ["Names under it", (n) => n.everything ? "Also go there" : ""]], "None yet. Devices with a fixed address have a name already."));
const dnssecField = () => h("label", { className: "check" }, h("input", { type: "checkbox", checked: draft.dnssec, onchange: (e) => { draft.dnssec = e.target.checked; save(); } }),
  h("span", {}, "Check signed answers (DNSSEC)", h("br", {}), h("small", { className: "soft" }, "Refuses forged answers for the sites that sign theirs. It needs one of the encrypted servers above, or a server that supports it")), unapplied("dnssec"));

/* ---------- services for the networks ---------- */

function networkBoxes(key, label) {
  const chosen = () => (draft[key] || { networks: [] }).networks, names = Object.keys(draft.network_services).sort();
  if (!names.length) return h("p", { className: "soft" }, "First turn on DHCP or DNS for a network, on the page DHCP and DNS.");
  return h("div", { className: "choices" }, names.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `${label} on ${name}`, checked: chosen().includes(name), onchange: (e) => {
    const next = toggled(chosen(), name, e.target.checked);
    draft[key] = next.length ? { networks: next.sort() } : null;
    save();
  } }), networkName(name))), unapplied(key));
}

const extrasPage = () => [
  h("h1", {}, "Network services"),
  part("Name on the internet (dynamic DNS)", "The address that your provider gives you can change. The firewall tells it to a service such as DuckDNS, so that a name like myhouse.duckdns.org always leads to you. Use this name for the VPN.",
    h("div", { className: "both" }, active().dynamic_dns.length > 0 && button("Update now", sendTest), button("Add name", () => edit("dynamic_dns"), "main", { ariaLabel: "Add a dynamic DNS name" })),
    table("dynamic_dns", [["Name", (d) => d.host], ["Service", (d) => DNS_PROVIDERS[d.provider]], ["Status", (d) => reportOf(d.name)]], "No name yet.")),
  part("Time server (NTP)", "Cameras, phones and computers without internet get the right time from the firewall. Devices that use DHCP learn it by themselves.", null, networkBoxes("time_server", "Time server")),
  part("Find printers, TVs and speakers in other networks", "Phones look for AirPrint, AirPlay, Chromecast and Sonos only in their own network. The firewall passes these announcements on between the networks that you tick (mDNS). To use what was found, a rule must allow the connection.", null, networkBoxes("mdns", "Find devices"),
    (draft.mdns || { networks: [] }).networks.length === 1 && h("p", { className: "notice" }, "Tick at least two networks. With one there is nothing to pass on.")),
  ...guestParts(),
];

async function sendTest() {
  try {
    await call("/api/reports/test", {});
    toast("The firewall sends it now. The result appears here in a moment.");
    for (const wait of [4000, 12000]) setTimeout(() => refresh(true).catch(() => {}), wait);
  } catch (error) { toast(error.message); }
}

const noticeParts = () => [
  part("Notifications", "The firewall tells you at once, wherever you are. If the internet is gone, the message comes when it is back.",
    h("div", { className: "both" }, active().notices.length > 0 && button("Send a test", sendTest), button("Add notification", () => edit("notices"), "main")),
    table("notices", [["Name", (n) => n.name], ["Goes to", (n) => [NOTICE_KINDS[n.kind].split(",")[0], n.to && `, ${n.to}`]], ["When", (n) => n.events.map((e) => NOTICE_EVENTS[e]).join(". ")], ["Status", (n) => reportOf(n.name)]], "Nobody is told yet.")),
  part("Send the log to another machine", "To a syslog server, for example on a NAS. Then the log survives if the firewall breaks.", null,
    draft.syslog ? simpleTable(["Server", "Status", ""], [[`${draft.syslog.server}, port ${draft.syslog.port} ${draft.syslog.protocol.toUpperCase()}`, [reportOf("remote log"), unapplied("syslog")], [button("Change", editSyslog, "plain", { ariaLabel: "Change the log server" }), button("Stop", () => { draft.syslog = null; save(); }, "plain danger", { ariaLabel: "Stop sending the log" })]]])
      : h("div", {}, button("Choose a server", editSyslog))),
  flowPart(),
];

function editSyslog() {
  const old = draft.syslog || { server: "", port: 514, protocol: "udp" };
  dialog("Send the log to another machine", (close) => form([
    field("Server", input("server", { value: old.server }), "Its address or name"), field("Port", input("port", { value: old.port })),
    field("Protocol", h("select", { name: "protocol" }, [["udp", "UDP, the usual one"], ["tcp", "TCP"]].map(([value, text]) => h("option", { value, selected: value === old.protocol }, text)))),
    h("p", { className: "hint" }, "The log is not encrypted on its way, so keep it inside your own network."),
  ], "Save to draft", async (data) => {
    const before = clone(draft);
    draft.syslog = { server: data.get("server").trim(), port: numberOr(data.get("port")), protocol: data.get("protocol") };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

async function wake(device) {
  try {
    await call("/api/wake", { mac: device.mac });
    toast(`The signal to start was sent to ${nameOf(device.address)}. It works only if Wake-on-LAN is on in that device.`);
  } catch (error) { toast(error.message); }
}

/* ---------- automatic backups ---------- */

const emailNotices = () => draft.notices.filter((n) => n.kind === "email");

function autoBackupPart() {
  const now = draft.auto_backup;
  return part("Automatic backups", "After every change, the firewall sends its settings to a NAS, a cloud folder or your mailbox. The file is locked with your passphrase, so nobody else can read it. Keep the passphrase somewhere else than on this firewall.", null,
    now ? simpleTable(["Goes to", "Status", ""], [[now.notice ? `Email, as set in ${now.notice}` : now.url, [reportOf("automatic backup"), unapplied("auto_backup")], [button("Change", editAutoBackup, "plain", { ariaLabel: "Change the automatic backup" }), button("Stop", () => { draft.auto_backup = null; save(); }, "plain danger", { ariaLabel: "Stop the automatic backup" })]]])
      : h("div", {}, button("Set up", editAutoBackup, "", { ariaLabel: "Set up automatic backups" })));
}

function editAutoBackup() {
  const old = draft.auto_backup || {};
  dialog("Automatic backups", (close) => {
    const saved = "Saved. Type here only to change it", secret = (name, has) => input(name, { type: "password", autocomplete: "new-password", placeholder: has ? saved : "" });
    const web = h("div", { className: "stack" }, field("Address of the folder", input("url", { value: old.url || "" }), "The WebDAV address of your NAS or Nextcloud, for example https://192.168.50.20:5006/backup. The folder must exist"),
      field("User name", input("user", { value: old.user || "" })), field("Password", secret("secret", old.secret)));
    const mail = h("div", { className: "stack" }, emailNotices().length ? field("With the settings of", h("select", { name: "notice" }, emailNotices().map((n) => h("option", { value: n.name, selected: n.name === old.notice }, `${n.name}, to ${n.to}`)))) : h("p", { className: "notice" }, "First add an email notification on the page Alerts. The backup then uses its mail server."));
    const show = (way) => { web.hidden = way !== "web"; mail.hidden = way !== "mail"; };
    show(old.notice ? "mail" : "web");
    return form([
      field("Where it goes", h("select", { name: "way", onchange: (e) => show(e.target.value) }, h("option", { value: "web" }, "A folder on a NAS or in a cloud (WebDAV)"), h("option", { value: "mail", selected: Boolean(old.notice) }, "My mailbox"))),
      web, mail,
      field("Passphrase", secret("passphrase", old.passphrase), "At least 12 characters. Without it, nobody can open the backups, not even you"),
      field("Passphrase again", secret("again", old.passphrase)),
    ], "Save to draft", async (data) => {
      const typed = data.get("passphrase"), keep = async (value, before) => value ? (await call("/api/secret", { value })).secret : before;
      if (typed !== data.get("again")) throw new Error("The two passphrases are different.");
      if (typed ? typed.length < 12 : !old.passphrase) throw new Error("Choose a passphrase of at least 12 characters.");
      const mailed = data.get("way") === "mail";
      if (mailed && !data.get("notice")) throw new Error("First add an email notification on the page Alerts.");
      const passphrase = await keep(typed, old.passphrase), secretName = mailed ? null : await keep(data.get("secret"), old.secret), before = clone(draft);
      draft.auto_backup = { passphrase, ...(mailed ? { notice: data.get("notice") } : { url: data.get("url").trim(), user: data.get("user").trim(), ...(secretName && { secret: secretName }) }) };
      try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
      close();
      save();
    }, close);
  });
}

/* ---------- the sign-in page for guests ---------- */

const portalHours = (hours) => hours % 24 ? `${hours} hour${hours === 1 ? "" : "s"}` : `${hours / 24} day${hours === 24 ? "" : "s"}`;
const HOURS = [1, 2, 4, 8, 12, 24, 72, 168, 720, 2160, 8760];
const hoursField = (label, value) => field(label, h("select", { name: "hours" }, [...new Set([...HOURS, value])].sort((a, b) => a - b).map((n) => h("option", { value: n, selected: n === value }, portalHours(n)))), "After that, the device has to sign in again");

function guestParts() {
  const now = draft.guest_portal;
  const about = "Visitors on a guest network see a page of yours before they reach the internet. They press a button there, or type a code that you gave them. Phones and laptops open the page by themselves.";
  if (!now) return [part("Sign-in page for guests", about, null, h("div", {}, button("Set up", editPortal, "", { ariaLabel: "Set up the sign-in page for guests" })))];
  return [
    part("Sign-in page for guests", about, null,
      simpleTable(["Networks", "Page", "How they sign in", ""], [[now.networks.map(networkName).join(", "), [now.title || "Welcome", " ", unapplied("guest_portal")], now.codes.length ? "With a code" : `With a button, for ${portalHours(now.hours)}`,
        [button("Change", editPortal, "plain", { ariaLabel: "Change the sign-in page for guests" }), button("Turn off", () => { draft.guest_portal = null; save(); }, "plain danger", { ariaLabel: "Turn off the sign-in page for guests" })]]]),
      h("h3", {}, "Codes"),
      now.codes.length ? simpleTable(["For", "Code", "Works", ""], now.codes.map((code) => [code.name, h("code", {}, code.code), [`${portalHours(code.hours)} on ${code.devices ? `up to ${code.devices} device${code.devices === 1 ? "" : "s"}` : "any number of devices"}`, code.until && `, until ${new Date(`${code.until}T12:00`).toLocaleDateString()}`],
        [button("Edit", () => editCode(code.name), "plain", { ariaLabel: `Edit the code for ${code.name}` }), button("Delete", () => { draft.guest_portal.codes = draft.guest_portal.codes.filter((other) => other.name !== code.name); save(); }, "plain danger", { ariaLabel: `Delete the code for ${code.name}` })]]))
        : h("p", { className: "soft" }, "No codes. Everybody can get in with the button."),
      h("div", {}, button("Add code", () => editCode(), "", { ariaLabel: "Add a code for guests" }))),
    active().guest_portal && part("Guests now", "The devices that signed in.", null,
      guests.length ? simpleTable(["Device", "Network", "Code", "Until", ""], guests.map((g) => [shownDevice(g.address), networkName(g.network), g.code || "Button", new Date(g.until * 1000).toLocaleString(),
        canChange() && button("Sign out", () => signOut(g), "plain danger", { ariaLabel: `Sign out ${g.address}` })])) : h("p", { className: "soft" }, "Nobody is signed in.")),
  ];
}

async function signOut(guest) {
  try {
    await call("/api/guests/end", { network: guest.network, mac: guest.mac });
    toast(`${nameOf(guest.address)} is signed out.`);
    await refresh(true);
  } catch (error) { toast(error.message); }
}

async function keepPortal(next, close) {
  const before = clone(draft);
  draft.guest_portal = next;
  try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
  close();
  save();
}

function editPortal() {
  const old = draft.guest_portal || { networks: [], title: "", text: "", hours: 12, codes: [], exempt: [] };
  const names = Object.keys(draft.network_services).filter((name) => name !== VPN).sort();
  dialog("Sign-in page for guests", (close) => names.length ? form([
    h("fieldset", {}, h("legend", {}, "Networks"), h("div", { className: "choices" }, names.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: "networks", value: name, checked: old.networks.includes(name) }), networkName(name)))),
      h("span", { className: "hint" }, "Every device in them has to sign in, so do not choose the network that you use yourself")),
    field("Title of the page", input("title", { value: old.title, placeholder: "Welcome" })),
    field("Text", h("textarea", { name: "text", rows: 4, value: old.text }), "For example the rules of your WiFi, or whom to ask for a code"),
    hoursField("With the button, a device stays signed in for", old.hours),
    h("div", { className: "field" }, h("span", { className: "soft" }, "Devices that need no sign-in"), devicePicker("exempt", old.exempt || [], { macs: true, groups: true, lists: false, label: "Devices that need no sign-in" }), h("span", { className: "hint" }, "For example a printer or a TV, which cannot open a page")),
  ], "Save to draft", (data) => keepPortal({ ...old, networks: data.getAll("networks"), title: data.get("title").trim(), text: data.get("text").replaceAll("\r", "").trim(), hours: Number(data.get("hours")), exempt: pickedDevices(data, "exempt") || [] }, close), close)
    : [h("p", {}, "First turn on DHCP or DNS for a network, on the page DHCP and DNS."), h("div", { className: "actions" }, button("Close", close, "main"))]);
}

// Without letters and digits that look alike.
const newCode = () => [...crypto.getRandomValues(new Uint8Array(8))].map((n) => "abcdefghjkmnpqrstuvwxyz23456789"[n % 31]).join("").replace(/^(.{4})/, "$1-");

function editCode(name = null) {
  const old = draft.guest_portal.codes.find((code) => code.name === name) || { name: "", code: newCode(), hours: 24, devices: null, until: null };
  dialog(name ? "Edit code" : "Add code", (close) => form([
    field("For", input("name", { value: old.name }), "Whom or what it is for, for example family or room-12"),
    field("Code", input("code", { value: old.code }), "Give this to the guest. Capital letters do not matter"),
    hoursField("A device stays signed in for", old.hours),
    field("Number of devices", input("devices", { value: old.devices ?? "" }), "That use it at the same time. Leave empty for any number"),
    field("Last day", input("until", { type: "date", value: old.until || "" }), "Leave empty if the code has no end"),
  ], "Save to draft", (data) => {
    const code = { name: data.get("name").trim(), code: data.get("code").trim(), hours: Number(data.get("hours")), devices: data.get("devices").trim() ? numberOr(data.get("devices").trim()) : null, until: data.get("until") || null };
    const codes = [...draft.guest_portal.codes], at = codes.findIndex((other) => other.name === name);
    if (at < 0) codes.push(code); else codes[at] = code;
    return keepPortal({ ...draft.guest_portal, codes }, close);
  }, close));
}

/* ---------- dynamic routing ---------- */

// Our networks with a fixed address, which other routers can learn.
const tellable = () => Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] !== "WAN" && (planned(draft, name) || {}).mode === "static").sort();
const boxes = (key, names, chosen, label, hint) => h("fieldset", {}, h("legend", {}, label), h("div", { className: "choices" }, names.length ? names.map((name) => h("label", { className: "check" }, h("input", { type: "checkbox", name: key, value: name, checked: chosen.includes(name) }), networkName(name))) : h("span", { className: "hint" }, "No network has a fixed address yet")), h("span", { className: "hint" }, hint));

function neighborStatus(n) {
  if (!same(draft.routing, active().routing)) return "Not applied yet";
  const found = learned.neighbors.find((other) => other.kind === "BGP" && other.address === n.address);
  return !found ? "Starting" : found.up ? [h("span", { className: "allow" }, "Connected"), h("br", {}), h("small", {}, `${countOf(found.routes, "network")} learned`)] : h("span", { className: "deny" }, "No answer yet");
}

function routingPart() {
  const now = draft.routing, about = "Learns the way to networks behind other routers by itself, and tells them about yours. For larger networks with several routers. In a home you do not need it. The rules still decide who may go there.";
  if (!now) return part("Dynamic routing", about, null, h("div", {}, button("Set up OSPF", () => editInside("ospf")), " ", button("Add BGP neighbor", () => editNeighbor()), " ", button("Set up RIP", () => editInside("rip"))));
  const used = same(now, active().routing);
  const inside = (key, label) => {
    const near = learned.neighbors.filter((n) => n.kind === label), item = now[key];
    return [label, item ? [`On ${item.networks.map(networkName).join(", ")}${key === "ospf" ? `, area ${item.area || 0}` : ""}`, h("br", {}), h("small", {}, !used ? "not applied yet" : near.length ? near.map((n) => `${n.address}: ${n.up ? "connected" : n.state}`).join(", ") : "No other router answers yet")] : "Off",
      [button(item ? "Change" : "Set up", () => editInside(key), "plain", { ariaLabel: `Change ${label}` }), item && button("Turn off", () => leaveRouting({ [key]: null }), "plain danger", { ariaLabel: `Turn off ${label}` })]];
  };
  return part("Dynamic routing", about, null,
    used && learned.problem && h("p", { className: "error" }, learned.problem),
    simpleTable(["What", "Setting", ""], [
      ["Our networks that others learn", now.announce.map(networkName).join(", ") || "None", button("Change", editAnnounced, "plain", { ariaLabel: "Change the networks that others learn" })],
      inside("ospf", "OSPF"), inside("rip", "RIP")]),

    h("h3", {}, "BGP neighbors"),
    now.bgp ? simpleTable(["Name", "Address", "AS number", "Status", ""], now.bgp.neighbors.map((n) => [n.name, n.address, n.as, neighborStatus(n), [button("Edit", () => editNeighbor(n.name), "plain", { ariaLabel: `Edit ${n.name}` }), button("Delete", () => { const neighbors = draft.routing.bgp.neighbors.filter((other) => other.name !== n.name); leaveRouting({ bgp: neighbors.length ? { ...draft.routing.bgp, neighbors } : null }); }, "plain danger", { ariaLabel: `Delete ${n.name}` })]])) : h("p", { className: "soft" }, "None."),
    h("div", {}, button("Add BGP neighbor", () => editNeighbor())),
    used && learned.routes.length > 0 && [h("h3", {}, "Learned networks"), simpleTable(["Network", "Through", "From"], learned.routes.map((r) => [r.network, `${r.gateway} on ${networkName(r.port)}`, r.from]))]);
}

function leaveRouting(change) {
  const next = { ...draft.routing, ...change };
  draft.routing = next.ospf || next.bgp || next.rip ? next : null;
  save();
}

async function keepRouting(change, close) {
  const before = clone(draft);
  draft.routing = { announce: tellable(), ospf: null, bgp: null, rip: null, ...draft.routing, ...change };
  try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
  close();
  save();
}

const editAnnounced = () => dialog("Our networks that others learn", (close) => form([boxes("announce", tellable(), draft.routing.announce, "Networks", "Other routers then send their traffic for these networks here")], "Save to draft", (data) => keepRouting({ announce: data.getAll("announce") }, close), close));

async function secretFrom(data, old, least, most, label) {
  const text = data.get("secret").trim();
  if (!text) return old || null;
  if (text.length < least || text.length > most || /\s/.test(text)) throw new Error(`${label}: use ${least} to ${most} characters without spaces.`);
  return (await call("/api/secret", { value: text })).secret;
}

function editInside(key) {
  const label = key.toUpperCase(), ospf = key === "ospf", old = (draft.routing || {})[key] || { networks: [], area: 0, secret: null };
  dialog(label, (close) => form([
    !ospf && h("p", { className: "soft" }, "RIP is old and slow to notice a change. Choose it only if the other router has neither OSPF nor BGP. Version 2 only."),
    boxes("networks", tellable(), old.networks, "Networks where the other routers are", "Only there does the firewall talk to them. Choose no network with devices that you do not trust"),
    ospf && field("Area", input("area", { value: old.area || 0 }), "The same on all routers there, most often 0"),
    field("Key", input("secret", { type: "password", autocomplete: "new-password", placeholder: old.secret ? "Saved. Type here only to change it" : "" }), "Up to 16 characters, the same on all routers (MD5, key number 1). Without a key, any device there could send wrong ways"),
  ], "Save to draft", async (data) => keepRouting({ [key]: { networks: data.getAll("networks"), ...(ospf && { area: numberOr(data.get("area").trim()) }), secret: await secretFrom(data, old.secret, 1, 16, "Key") } }, close), close));
}

function editNeighbor(name = null) {
  const bgp = (draft.routing || {}).bgp, old = (bgp ? bgp.neighbors : []).find((n) => n.name === name) || { name: "", address: "", as: "", secret: null };
  dialog(name ? "Edit BGP neighbor" : "Add BGP neighbor", (close) => form([
    field("Our AS number", input("ours", { value: bgp ? bgp.as : "" }), "For private use 64512 to 65534, for example 65001. It counts for all neighbors"),
    field("Name", input("name", { value: old.name }), "Letters, digits, - and _"),
    field("Address", input("address", { value: old.address }), "Of the other router, for example 192.168.50.2"),
    field("Its AS number", input("as", { value: old.as })),
    field("Password", input("secret", { type: "password", autocomplete: "new-password", placeholder: old.secret ? "Saved. Type here only to change it" : "" }), "The same on both sides (MD5). Leave it empty if the other side has none"),
  ], "Save to draft", async (data) => {
    const text = (key) => data.get(key).trim(), next = { name: text("name"), address: text("address"), as: numberOr(text("as")), secret: await secretFrom(data, old.secret, 1, 80, "Password") };
    const now = ((draft.routing || {}).bgp || { neighbors: [] }).neighbors, neighbors = name ? now.map((n) => n.name === name ? next : n) : [...now, next];
    await keepRouting({ bgp: { as: numberOr(text("ours")), neighbors } }, close);
  }, close));
}

/* ---------- websites on servers inside ---------- */

let certificates = {};
const INSIDE_KIND = { all: "Everything", ipv4: "IPv4", ipv6: "IPv6", arp: "Looking for addresses (ARP)", other: "Anything else, not IP" };
const SITE_SPREAD = { share: "share the visitors", backup: "wait until the first one fails" };

function siteState(site) {
  if (!same(draft.websites, active().websites)) return h("span", { className: "soft" }, "Not applied yet");
  const found = certificates[site.host.toLowerCase()];
  if (!found) return h("span", { className: "soft" }, "Starting…");
  if (found.problem) return h("span", { className: "deny" }, found.problem);
  return found.until ? ["Certificate works", h("br", {}), h("small", {}, `Until ${new Date(found.until * 1000).toLocaleDateString()}. It is renewed by itself`)] : h("span", { className: "soft" }, "Getting a certificate…");
}

const websitesPart = () => part("Websites", "Several websites on your own servers behind one internet address, each found by its name. The firewall gets a free certificate for each name from Let's Encrypt and renews it. For this, the ports 80 and 443 must arrive here from the internet.",
  button("Add website", () => edit("websites")),
  table("websites", [["Name", (s) => s.name], ["On the internet", (s) => h("a", { href: `https://${s.host}`, target: "_blank", rel: "noreferrer" }, s.host)], ["Goes to", (s) => [`${s.to_address}:${s.to_port || 80}${s.https ? ", https" : ""}`, (s.more || []).length > 0 && [h("br", {}), h("small", {}, `${s.spread === "backup" ? "If it fails" : "Shared with"}: ${s.more.join(", ")}`)]]], ["Certificate", siteState]], "No websites. With this, you need no port forward for a web server."),
  draft.websites.length > 0 && h("p", { className: "soft" }, "Everybody on the internet can open these websites, so each needs a good login of its own. By adding one, you accept the terms of Let's Encrypt."));

/* ---------- records of connections ---------- */

const flowPart = () => part("Send records of connections to another machine", "Who talked to whom, when, and how much, for programs such as ntopng or Grafana (NetFlow or IPFIX). Not what was said.", null,
  draft.flow_export ? simpleTable(["Server", "Kind", "Networks", ""], [[`${draft.flow_export.server}, port ${draft.flow_export.port || 2055}`, draft.flow_export.kind === "ipfix" ? "IPFIX" : "NetFlow 9", [draft.flow_export.networks.map(networkName).join(", "), " ", unapplied("flow_export")],
    [button("Change", editFlows, "plain", { ariaLabel: "Change where the records go" }), button("Stop", () => { draft.flow_export = null; save(); }, "plain danger", { ariaLabel: "Stop sending the records" })]]])
    : h("div", {}, button("Choose a machine", editFlows)));

function editFlows() {
  const names = Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] !== "WAN" && (planned(draft, name) || {}).mode === "static").sort(), old = draft.flow_export || { server: "", port: 2055, kind: "netflow", networks: names };
  dialog("Send records of connections", (close) => form([
    field("Address of the machine", input("server", { value: old.server }), "For example 192.168.50.20"), field("Port", input("port", { value: old.port || 2055 }), "Mostly 2055"),
    field("Kind", h("select", { name: "kind" }, [["netflow", "NetFlow 9"], ["ipfix", "IPFIX"]].map(([value, text]) => h("option", { value, selected: value === old.kind }, text)))),
    boxes("networks", names, old.networks, "Networks", "Connections from and to these are reported"),
    h("p", { className: "hint" }, "The records are not encrypted on their way, so keep them inside your own network."),
  ], "Save to draft", (data) => tryDraft("flow_export", { server: data.get("server").trim(), port: numberOr(data.get("port").trim()), kind: data.get("kind"), networks: data.getAll("networks") }, close), close));
}

async function tryDraft(key, value, close) {
  const before = clone(draft);
  draft[key] = value;
  try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
  close();
  save();
}

/* ---------- passwords on another server ---------- */

const isLdap = (server) => server.kind === "ldap";

const signInPart = () => part("Passwords on another server", "People can sign in here with the password that they have on your Windows Server or another directory, by RADIUS or LDAP. The role and the phone code stay on this firewall. Keep one admin whose password is here, for the day when that server is off.", null,
  draft.sign_in_server ? simpleTable(["Server", "Used by", ""], [[[`${draft.sign_in_server.server}, port ${draft.sign_in_server.port || (isLdap(draft.sign_in_server) ? 636 : 1812)}, ${isLdap(draft.sign_in_server) ? "LDAP" : "RADIUS"} `, unapplied("sign_in_server")], users.filter((u) => u.outside).map((u) => u.user).join(", ") || "Nobody yet. Tick it when you add a user",
    [button("Change", editSignIn, "plain", { ariaLabel: "Change the server for logins" }), button("Remove", () => { draft.sign_in_server = null; save(); }, "plain danger", { ariaLabel: "Remove the server for logins" })]]])
    : h("div", {}, button("Choose a server", editSignIn, "", { ariaLabel: "Choose a server for logins" })));

function editSignIn() {
  const old = draft.sign_in_server || { server: "", secret: null }, was = isLdap(old) ? "ldap" : "radius";
  const radius = h("div", { className: "stack" },
    field("Secret", input("secret", { type: "password", autocomplete: "new-password", placeholder: old.secret ? "Saved. Type here only to change it" : "" }), "The one that you set there for this firewall. Make it long: 20 characters or more"),
    h("p", { className: "hint" }, "On the server, add this firewall as a RADIUS client, allow the method PAP, and turn on Message-Authenticator."));
  const ldap = h("div", { className: "stack" },
    field("Account name there", input("account", { value: old.account || "" }), "With {user} where the user name goes. For Windows: {user}@office.lan with your own domain. For others, for example uid={user},ou=people,dc=office,dc=lan"),
    field("Certificate", h("textarea", { name: "certificate", rows: 5, spellcheck: false, value: old.certificate || "" }), "The one of your own certificate authority, or of the server, as text. Leave it empty if a public authority made it"),
    h("p", { className: "hint" }, "The connection is always encrypted (LDAPS), and the name above must be the one in the server's certificate."));
  const port = input("port", { value: old.port || "", placeholder: was === "ldap" ? "636" : "1812" });
  const show = (kind) => { radius.hidden = kind === "ldap"; ldap.hidden = kind !== "ldap"; port.placeholder = kind === "ldap" ? "636" : "1812"; };
  show(was);
  dialog("Passwords on another server", (close) => form([
    field("Kind", h("select", { name: "kind", onchange: (e) => { port.value = ""; show(e.target.value); } }, [["radius", "RADIUS"], ["ldap", "LDAP (Windows domain, OpenLDAP and others)"]].map(([key, text]) => h("option", { value: key, selected: key === was }, text)))),
    field("Server", input("server", { value: old.server }), "Its address, for example 192.168.50.10, or for LDAP also its name. Best in your own network"), field("Port", port, "Leave it empty for the usual one"),
    radius, ldap,
  ], "Save to draft", async (data) => {
    const kind = data.get("kind"), next = { kind, server: data.get("server").trim(), ...(data.get("port").trim() && { port: numberOr(data.get("port").trim()) }) };
    return tryDraft("sign_in_server", kind === "ldap" ? { ...next, account: data.get("account").trim(), certificate: data.get("certificate").trim() } : { ...next, secret: await secretFrom(data, old.secret, 8, 128, "Secret") }, close);
  }, close));
}
