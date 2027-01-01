"use strict";
/* The search above the menu: pages, settings, and everything the admin made or that is in the network. It runs in the
   browser, on what the page already has, so the suggestions follow every letter and nothing is sent anywhere. */

// For each page the title of its parts, and other words people use for them. A test compares the titles with the pages.
const FINDABLE = {
  Dashboard: ["home overview start status", {
    "Internet": "speed test bandwidth upload download latency ping provider isp cpu processor memory ram temperature graph", "Warnings": "problems", "Kinds of devices": "phones laptops", "Latest alerts": "",
    "Devices using the most data": "top usage bandwidth", "Top apps": "usage", "Top sites": "usage websites", "Ads and trackers blocked today": "", "Blocked by the rules": "denied dropped" }],
  Activity: ["websites sites apps usage history traffic tracking monitor", { "Apps": "usage", "Sites": "websites visited", "Traffic": "chart data", "Networks": "turn on record days keep" }],
  Devices: ["clients computers phones online offline name picture map topology network plan", {}],
  Blocked: ["denied refused websites reason", { "Most blocked sites": "", "What was blocked": "reason why", "Records": "turn on keep days", "Page for blocked sites": "message contact admin https certificate" }],
  "Intrusion prevention": ["ips ids suricata snort attack malware threat security virus", { "Protection": "turn on emerging threats rules", "What was found": "attacks malware alerts", "Ignored": "false positive suppress" }],
  Alerts: ["notifications warnings", { "What happened": "new devices outage events", "Notifications": "email mail smtp telegram pushover slack discord webhook tell message", "Send the log to another machine": "syslog remote server siem", "Send records of connections to another machine": "netflow ipfix ntopng grafana flows sflow", "Decoy addresses": "honeypot trap intruder" }],
  Network: ["ports ethernet", {
    "Internet (WAN)": "main primary backup failover outage provider isp load balancing multi wan", "Traffic for a chosen internet port": "second wan policy routing load", "Speed of the internet line": "qos bufferbloat shaping traffic cake latency lag", "What goes first": "priority qos voip calls gaming traffic", "Protection of the internet ports": "bogon spoofing private anti", "IPv6": "internet protocol 6 prefix delegation dhcpv6 slaac ra nat64 dns64 only", "Who can reach what": "zones matrix access",
    "Interfaces": "ports ethernet zone wan lan dmz mgmt ip address dhcp static gateway", "Several ports as one": "switch bridge bond lag lacp aggregation link failover trunk ethernet", "Sign-in at a port (802.1X)": "eap peap tls provider certificate authentication supplicant wpa radius", "VLANs": "virtual lan tag trunk network number", "Switches and WiFi": "radius access point ap ssid managed vlan",
    "Dynamic routing": "ospf bgp rip frr neighbor autonomous system learned routes", "Static routes": "gateway router next hop", "Two firewalls": "high availability ha carp vrrp failover redundancy cluster pair standby second machine", "Access to the firewall itself": "management ssh cockpit open ports https login page", "Certificate of this page": "ssl tls https certificate authority ca pem key web gui browser warning" }],
  Rules: ["firewall policy policies allow block deny accept order priority schedule zones", { "Rules inside a network": "layer 2 ethernet mac hardware address arp switch known devices only same network" }],
  NAT: ["address translation", { "Websites": "reverse proxy haproxy caddy acme lets encrypt certificate https host name virtual server publish nginx load balancer", "Port forwards": "open port inbound server game destination dnat reflection hairpin loopback inside", "1:1 NAT": "one to one public address binat", "Outbound translation": "masquerade snat source internet address" }],
  Objects: ["names", { "Groups": "device groups kids cameras", "Addresses": "hosts networks ip names", "Address lists": "url table alias blocklist attackers download spamhaus tor", "Services": "ports protocols tcp udp" }],
  "DHCP and DNS": ["ip addresses names", {
    "Networks": "dhcp range pool lease server gateway", "Devices with an address from the firewall": "dhcp leases clients", "Devices that always get the same address": "reservation fixed static ip mac",
    "Where the firewall looks up names": "dns server encrypted doh dot cloudflare quad9 google upstream dnssec", "Your own names": "host override record local dns" }],
  "Network services": ["ntp mdns ddns", {
    "Name on the internet (dynamic DNS)": "ddns duckdns cloudflare no-ip dynv6 address changes", "Time server (NTP)": "clock ntp", "Sign-in page for guests": "captive portal hotspot voucher code wifi visitors splash", "Guests now": "captive portal signed in", "Find printers, TVs and speakers in other networks": "mdns avahi bonjour airplay airprint chromecast sonos multicast" }],
  "Ad blocking": ["ads trackers dns filter content parental", {
    "Today": "counts", "Networks": "turn on where", "What to block": "lists ads trackers malware phishing adult gambling social dangerous", "Safe search": "google bing youtube restricted kids parental", "Block apps": "tiktok youtube games social",
    "Allowed sites": "whitelist allowlist exception unblock website", "Always blocked": "blacklist blocklist website domain", "Devices without the filter": "exception skip exclude", "Last blocked": "", "Most blocked today": "", "YouTube ads": "browser ublock" }],
  Countries: ["geo geoip region block country", { "Blocked countries": "geo geoip region" }],
  VPN: ["wireguard remote access tunnel road warrior", {
    "Reach your networks from elsewhere": "wireguard remote access server set up endpoint", "Users": "people connect", "User groups": "access rights networks", "Keys": "wireguard qr code phone laptop file configuration",
    "OpenVPN": "ovpn openvpn connect tcp 443 hotel", "Built into iPhone, iPad and Mac": "ikev2 ipsec native apple ios macos android strongswan profile without app", "Other sites": "site to site branch office remote network tunnel", "Firewalls of other brands (IPsec)": "ikev2 ipsec site to site fortinet cisco sonicwall pfsense azure aws strongswan tunnel", "Firewalls that only know OpenVPN": "openvpn site to site ovpn file client pfsense opnsense peer branch office", "VPN services": "proton mullvad nord provider send traffic client" }],
  Templates: ["profiles policy", {
    "Network templates": "profile policy group network", "Isolate a device": "quarantine cut off block", "Friction Mode": "interrupt slow kids games videos", "Speed limits": "bandwidth qos throttle shaping mbit", "Guest: internet only": "visitors wifi" }],
  Log: ["firewall traffic denied allowed packets connections", {}],
  "Other firewalls": ["fleet central several many sites remote branch office nexus", { "Firewalls that this one watches": "monitor status fleet dashboard", "Let another firewall watch this one": "code token access", "Settings for other firewalls": "share sync central template push", "Settings from another firewall": "share sync central follow copy pull" }],
  Terminal: ["command console shell ping colors", {}],
  Backup: ["export import settings", { "Save a backup": "download export file", "Restore a backup": "upload import file", "Automatic backups": "nas webdav nextcloud synology cloud encrypted passphrase email" }],
  Updates: ["software upgrade new version patch apt packages system", { "The firewall itself": "firmware upgrade install file", "The operating system": "ubuntu debian security patches packages apt", "Restart needed": "reboot" }],
  History: ["audit changes undo", { "Versions": "undo go back restore changes", "Older versions of the firewall": "update upgrade downgrade program rollback boot environment snapshot", "Who did what": "audit logins events" }],
  Users: ["accounts admins password role", { "Passwords on another server": "radius ldap active directory windows nps freeradius single sign-on domain", "Who can sign in": "accounts admin password phone code login link", "What the roles may do": "admin operator auditor permissions rights" }],
};
const MADE = {  // the page of everything that has a name of its own
  rules: "Rules", inside_rules: "Rules", port_forwards: "NAT", outbound_nat: "NAT", wan_choices: "Network", port_groups: "Network", vlans: "Network", routes: "Network", vlan_switches: "Network", addresses: "Objects", address_groups: "Objects", services: "Objects",
  reservations: "DHCP and DNS", network_templates: "Templates", isolated_devices: "Templates", friction: "Templates", limits: "Templates", guest_networks: "Templates",
  vpn_users: "VPN", vpn_groups: "VPN", vpn_devices: "VPN", vpn_sites: "VPN", ipsec_sites: "VPN", openvpn_sites: "VPN", vpn_services: "VPN", decoys: "Alerts",
  priorities: "Network", one_to_one: "NAT", address_lists: "Objects", dns_names: "DHCP and DNS", dynamic_dns: "Network services", notices: "Alerts", other_firewalls: "Other firewalls",
};
const MAKE = [  // what can be started from here
  ["Updates", "Check for updates", "look again new version upgrade", () => { goTo("Updates"); checkUpdates(); }, () => mayUpdate()],
  ["Updates", "Restart or shut down the machine", "reboot power off poweroff halt switch off", () => askPower(), () => session.role === "Admin"],
  ["Rules", "Add rule", "new allow block", () => edit("rules")], ["Rules", "Add a rule inside a network", "new layer 2 ethernet mac", () => edit("inside_rules")], ["NAT", "Add port forward", "new open port", () => edit("port_forwards")], ["NAT", "Add outbound translation", "new", () => edit("outbound_nat")],
  ["Network", "Add VLAN", "new network", () => addVlan(), () => Object.keys(draft.interface_addresses).length > 0], ["Network", "Add static route", "new", () => edit("routes")],
  ["Network", "Put ports together", "new switch bridge lag lacp bond", () => editPortGroup(), () => realPorts().length > 1],
  ["Objects", "Add group", "new devices", () => edit("address_groups")], ["Objects", "Add address", "new name", () => edit("addresses")], ["Objects", "Add service", "new port", () => edit("services")],
  ["DHCP and DNS", "Add device with a fixed address", "new reservation static", () => edit("reservations")], ["Templates", "Add speed limit", "new bandwidth", () => edit("limits")],
  ["Templates", "Add Friction Mode", "new interrupt", () => edit("friction")], ["Templates", "Add guest network", "new wifi", () => edit("guest_networks")], ["Alerts", "Add decoy", "new honeypot", () => edit("decoys")],
  ["NAT", "Add 1:1 NAT", "new public address", () => edit("one_to_one"), () => wanPorts().length > 0], ["Objects", "Add address list", "new url", () => edit("address_lists")], ["DHCP and DNS", "Add your own name", "new host dns", () => edit("dns_names")],
  ["Network services", "Add dynamic DNS name", "new ddns", () => edit("dynamic_dns")], ["Alerts", "Add notification", "new email telegram", () => edit("notices")],
  ["Other firewalls", "Add a firewall", "new fleet branch", () => editOther()], ["VPN", "Add VPN user", "new person key", () => addVpnUser(), () => vpnOn()], ["VPN", "Add VPN user group", "new", () => edit("vpn_groups"), () => Boolean(draft.vpn)],
  ["VPN", "Add a site", "new site to site office branch", () => edit("vpn_sites"), () => vpnOn()], ["VPN", "Add a site with IPsec", "new ikev2 ipsec site office", () => addIpsec()], ["VPN", "Add a VPN service", "new proton mullvad", () => addVpnService()], ["Users", "Add login user", "new account admin", () => editUser(), () => session.role === "Admin"],
];
const MOST_FOUND = 6;  // of one page

let wantedText = "";

// The words in a setting, without its field names and without keys, whose letters mean nothing.
const wordsIn = (item) => typeof item === "string" || typeof item === "number" ? [String(item)] : item && typeof item === "object"
  ? Object.entries(item).filter(([key]) => !/key/.test(key)).flatMap(([, value]) => wordsIn(value)) : [];

function findable() {
  const list = [], add = (place, title, words, open, note = "") => list.push({ place, title, words: `${words} ${note}`.toLowerCase(), open, note });
  for (const [place, [words, parts]] of Object.entries(FINDABLE)) {
    add(place, "", words, () => go(place));
    for (const [title, more] of Object.entries(parts)) add(place, title, more, () => goTo(place, title));
  }
  for (const d of allDevices()) {
    const name = nameOf(d.address);
    add("Devices", name, `${d.mac} ${d.maker} ${d.name}`, () => showDevice(d.address), name === d.address ? d.maker : d.address);
  }
  for (const { name } of live.interfaces) if (name !== VPN && !name.startsWith("vpnout-")) add("Network", name, `port ${draft.interfaces[name] || ""}`, () => goTo("Network", "Interfaces"), draft.interfaces[name] || "No zone");
  for (const [kind, place] of Object.entries(MADE)) for (const item of draft[kind]) add(place, item.name, wordsIn(item).join(" "), () => goTo(place, `${kind}:${item.name}`), SECTIONS[kind]);
  for (const name of BLOCKABLE) add("Ad blocking", `Block ${name}`, "app", () => goTo("Ad blocking", `app:${name}`));
  for (const [name, [title]] of Object.entries(LISTS)) add("Ad blocking", title, "block list", () => goTo("Ad blocking", `list:${name}`));
  if (canChange()) for (const [place, title, words, make, possible] of MAKE) if (!possible || possible()) add(place, title, words, () => { go(place); make(); });
  return list;
}

// 0 is best: how well one word fits. Behind the scenes only the start of a word counts, or part of an address.
function fits(word, title, others) {
  const at = title.indexOf(word);
  if (at === 0) return 0;
  if (at > 0) return /[a-z0-9]/.test(title[at - 1]) ? 2 : 1;
  return others.split(/[\s,/]+/).some((other) => other.startsWith(word)) || /\d[.:]|[.:]\d/.test(word) && others.includes(word) ? 3 : -1;
}

// The places in the order of their best match, each with its best entries.
function search(text) {
  const wanted = text.toLowerCase().split(/\s+/).filter(Boolean), places = new Map(), open = pages();
  if (!wanted.length) return [];
  for (const entry of findable()) {
    if (!open.includes(entry.place)) continue;
    const place = entry.place.toLowerCase(), scores = wanted.map((word) => entry.title ? fits(word, entry.title.toLowerCase(), entry.words) : fits(word, place, entry.words));
    // "vpn users": one word may name the page, if another one names the entry.
    if (entry.title && scores.some((score) => score >= 0)) wanted.forEach((word, n) => { if (scores[n] < 0 && fits(word, place, "") >= 0) scores[n] = 1; });
    if (scores.some((score) => score < 0)) continue;
    const found = places.get(entry.place) || { name: entry.place, own: null, entries: [], best: 99 }, score = scores.reduce((sum, one) => sum + one, 0);
    if (entry.title) found.entries.push({ ...entry, score }); else found.own = score;
    found.best = Math.min(found.best, score);
    places.set(entry.place, found);
  }
  return [...places.values()].sort((a, b) => a.best - b.best)
    .map((place) => ({ ...place, entries: place.entries.sort((a, b) => a.score - b.score).slice(0, MOST_FOUND) }));
}

// The text with the typed letters in bold.
function emphasized(text, wanted) {
  const small = text.toLowerCase(), marked = [...text].map(() => false);
  for (const word of wanted) for (let at = small.indexOf(word); at >= 0; at = small.indexOf(word, at + word.length)) marked.fill(true, at, at + word.length);
  const pieces = [];
  [...text].forEach((letter, n) => { if (n && marked[n] === marked[n - 1]) pieces[pieces.length - 1][1] += letter; else pieces.push([marked[n], letter]); });
  return h("span", {}, pieces.map(([bold, piece]) => bold ? h("b", {}, piece) : piece));
}

// The field and its results. The page draws around it, so typing goes on.
function searchField() {
  const box = h("input", { type: "search", ariaLabel: "Search the firewall", placeholder: "Search", title: "Press / to search", autocomplete: "off", spellcheck: false, value: wantedText });
  const results = h("ul", { id: "found", role: "listbox", ariaLabel: "Search results", hidden: true }), said = h("p", { className: "soft", role: "status" });
  let options = [], at = 0;
  const point = (next, move = false) => {
    at = next;
    options.forEach(([node], n) => { node.classList.toggle("at", n === at); node.ariaSelected = String(n === at); });
    if (!options[at]) return box.removeAttribute("aria-activedescendant");
    box.setAttribute("aria-activedescendant", options[at][0].id);
    if (move) options[at][0].scrollIntoView({ block: "nearest" });
  };
  const choose = (open) => { box.blur(); endSearch(); open(); };
  const show = () => {
    const wanted = wantedText.toLowerCase().split(/\s+/).filter(Boolean), found = search(wantedText);
    options = [];
    const option = (className, open, ...content) => {
      const node = h("li", { id: `found-${options.length}`, role: "option", className, onclick: () => choose(open) }, content);
      options.push([node, open]);
      return node;
    };
    results.replaceChildren(...found.flatMap((place) => [
      option("place", () => go(place.name), icon(place.name), emphasized(place.name, wanted)),
      ...place.entries.map((entry) => option("", entry.open, emphasized(entry.title, wanted), entry.note && h("small", {}, emphasized(entry.note, wanted)))),
    ]));
    results.hidden = !found.length;
    box.setAttribute("aria-expanded", String(found.length > 0));
    said.textContent = wanted.length && !found.length ? "Nothing found. Try another word, a name or an address." : "";
    // Enter opens the best match, not the page above it.
    point(found.length && found[0].entries.length && (found[0].own === null || found[0].entries[0].score < found[0].own) ? 1 : 0);
  };
  Object.entries({ role: "combobox", "aria-autocomplete": "list", "aria-controls": "found", "aria-expanded": "false" }).forEach(([key, value]) => box.setAttribute(key, value));
  results.onpointerdown = (e) => e.preventDefault();
  box.addEventListener("input", () => { wantedText = box.value; show(); });
  box.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); endSearch(); }
    else if (e.key === "Enter" && options[at]) { e.preventDefault(); choose(options[at][1]); }
    else if (["ArrowDown", "ArrowUp"].includes(e.key) && options.length) { e.preventDefault(); point((at + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length, true); }
  });
  const whole = h("div", { className: "finder", role: "search", "data-own": "" }, box, said, results);
  whole.show = () => { box.value = wantedText; show(); };
  if (wantedText) show();
  return whole;
}

function endSearch() {
  wantedText = "";
  const field = document.querySelector(".finder");
  if (field) field.show();
}

addEventListener("keydown", (e) => {
  const box = document.querySelector(".finder input"), typing = e.target.closest && e.target.closest("input, select, textarea");
  if (!box || document.querySelector("dialog[open]") || !(e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey || e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey))) return;
  e.preventDefault();
  box.focus();
  box.select();
});
