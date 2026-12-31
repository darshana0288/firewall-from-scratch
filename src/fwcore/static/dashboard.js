"use strict";
// The pages Dashboard, Devices, Activity and Alerts. app.js holds the helpers that they use and the frame around them.

const TIMES = { hour: ["1 hour", 1], day: ["1 day", 24], week: ["1 week", 168], month: ["1 month", 720] };
let dash = null, dashRange = "day", measure = "traffic", testing = false, testProblem = "";
let activity = null, activityRange = "day", activityDevice = null;
let events = [], oneDevice = null;

const speed = (bits) => bits < 1e6 ? `${Math.round(bits / 1e3)} kbps` : bits < 1e9 ? `${(bits / 1e6).toFixed(bits < 1e7 ? 1 : 0)} Mbps` : `${(bits / 1e9).toFixed(1)} Gbps`;
const milliseconds = (ms) => `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`;
const percent = (value) => `${value < 10 && value % 1 ? value.toFixed(1) : Math.round(value)}%`;
function lasting(seconds) {
  const [days, hours, minutes] = [Math.floor(seconds / 86400), Math.floor(seconds / 3600) % 24, Math.floor(seconds / 60) % 60];
  const say = (n, word) => n > 0 && `${n} ${word}${n > 1 ? "s" : ""}`;
  return [say(days, "day"), say(hours, "hour"), !days && say(minutes, "minute")].filter(Boolean).join(", ") || "Less than a minute";
}

function drawn(tag, props, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(props)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

// One choice out of a few, as buttons in a row.
const choice = (label, options, value, use) => h("div", { className: "choice reading", role: "group", ariaLabel: label },
  options.map(([key, text]) => h("button", { type: "button", ariaPressed: String(key === value), ariaLabel: `${label}: ${text}`, onclick: () => use(key) }, text)));

/* ---------- the chart ---------- */

const MEASURES = {
  traffic: { name: "Traffic", show: speed, least: 1e5, lines: [["Download", "down", (r, step) => r[1] * 8 / step], ["Upload", "up", (r, step) => r[2] * 8 / step]] },
  latency: { name: "Response time", show: milliseconds, least: 10, lines: [["Response time", "down", (r) => r[3]]] },
  loss: { name: "Packet loss", show: percent, least: 5, most: 100, lines: [["Packet loss", "down", (r) => r[4] ? r[5] / r[4] * 100 : null]] },
  connections: { name: "Connections", show: (n) => Math.round(n).toLocaleString(), least: 10, lines: [["Connections", "down", (r) => r[6]]] },
  processor: { name: "Processor", show: percent, least: 10, most: 100, lines: [["Processor", "down", (r) => r[7] ?? null]] },
  memory: { name: "Memory", show: percent, least: 10, most: 100, lines: [["Memory", "down", (r) => r[8] ?? null]] },
  heat: { name: "Temperature", show: (n) => `${Math.round(n)} °C`, least: 40, lines: [["Temperature", "down", (r) => r[9] ?? null]] },
};
const isOutage = (row) => row[4] > 0 && row[5] === row[4];

// A round number above the largest value, so that the lines of the grid have round numbers too.
function roundAbove(value) {
  const unit = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 4, 5, 8, 10].find((n) => n * unit >= value) * unit;
}

function timeLabels(from, to, most) {
  const step = [600, 1200, 3600, 7200, 14400, 21600, 43200, 86400, 2 * 86400, 5 * 86400, 10 * 86400].find((s) => (to - from) / s <= most) || 10 * 86400;
  const first = new Date(from * 1000), found = [];
  first.setHours(0, 0, 0, 0);
  for (let t = first.getTime() / 1000; t <= to; t += step) if (t >= from) found.push(t);
  return found.map((t) => {
    const date = new Date(t * 1000);
    return [t, step >= 86400 ? date.toLocaleDateString(undefined, { month: "short", day: "numeric" }) : date.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })];
  });
}

function drawChart(box, width) {
  const { series: { step, from, to, rows }, what, range, bar } = box.shows, height = width < 600 ? 260 : 400, left = 62, right = 12, top = 10, bottom = 26;
  const covered = (row) => Math.max(60, Math.min(step, to - row[0]));
  const lines = what.lines.map(([name, color, value]) => ({ name, color, points: rows.map((row) => [row[0], value(row, covered(row))]).filter((p) => p[1] !== null) }));
  const highest = Math.max(what.least, ...lines.flatMap((line) => line.points.map((p) => p[1])));
  const most = Math.min(what.most || Infinity, roundAbove(highest));
  const x = (t) => left + (Math.min(Math.max(t, from), to) - from) / (to - from) * (width - left - right), y = (value) => top + (1 - value / most) * (height - top - bottom);
  const svg = drawn("svg", { viewBox: `0 0 ${width} ${height}`, width, height, tabindex: 0, role: "img", "aria-label": `${what.name}, ${TIMES[range][0]}.${bar ? " The table below has the numbers." : ""} With the arrow keys you can read each point.` });
  for (const share of [0, .25, .5, .75, 1]) {
    svg.append(drawn("line", { x1: left, x2: width - right, y1: y(most * share), y2: y(most * share), class: share ? "grid" : "axis" }),
      drawn("text", { x: left - 8, y: y(most * share) + 4, "text-anchor": "end" }, share ? what.show(most * share) : "0"));
  }
  for (const [t, text] of timeLabels(from, to, Math.max(2, (width - left) / 95))) if (x(t) < width - 24) svg.append(drawn("text", { x: x(t), y: height - 6, "text-anchor": x(t) < left + 20 ? "start" : "middle" }, text));
  for (const { color, points } of [...lines].reverse()) {
    let path = "", area = "", start = null;
    points.forEach(([t, value], n) => {
      const last = points[n - 1], fresh = !last || t - last[0] > step * 1.5, end = !points[n + 1] || points[n + 1][0] - t > step * 1.5;
      if (fresh) start = x(t);
      path += `${fresh ? "M" : "L"}${x(t).toFixed(1)} ${y(value).toFixed(1)}${fresh && end ? "h.01" : ""}`;
      area += `${fresh ? `M${start.toFixed(1)} ${y(0)}L` : "L"}${x(t).toFixed(1)} ${y(value).toFixed(1)}${end ? `L${x(t).toFixed(1)} ${y(0)}Z` : ""}`;
    });
    svg.append(drawn("path", { d: area, class: `area ${color}` }), drawn("path", { d: path, class: `line ${color}` }));
  }
  const cross = drawn("line", { y1: top, y2: height - bottom, class: "cross", visibility: "hidden" }), dots = lines.map(({ color }) => drawn("circle", { r: 4, class: `dot ${color}`, visibility: "hidden" }));
  const tip = h("div", { className: "tip", hidden: true });
  svg.append(cross, ...dots);
  let at = rows.length - 1;
  const hide = () => { tip.hidden = true; [cross, ...dots].forEach((node) => node.setAttribute("visibility", "hidden")); };
  const show = (n) => {
    if (!rows[n]) return;
    at = n;
    const row = rows[n], place = x(row[0]);
    cross.setAttribute("x1", place); cross.setAttribute("x2", place); cross.setAttribute("visibility", "visible");
    lines.forEach(({ points }, i) => {
      const point = points.find((p) => p[0] === row[0]);
      dots[i].setAttribute("visibility", point ? "visible" : "hidden");
      if (point) { dots[i].setAttribute("cx", place); dots[i].setAttribute("cy", y(point[1])); }
    });
    tip.replaceChildren(h("strong", {}, whenOf(row[0], range)), ...lines.map(({ name, color, points }) => {
      const point = points.find((p) => p[0] === row[0]);
      return h("div", {}, h("i", { className: `key ${color}` }), h("span", {}, name), h("b", {}, point ? what.show(point[1]) : "Not measured"));
    }), isOutage(row) ? h("div", { className: "deny" }, "No internet") : "");
    tip.hidden = false;
    tip.style.left = `${Math.min(Math.max(0, place + 14 + tip.offsetWidth > width ? place - 14 - tip.offsetWidth : place + 14), width - tip.offsetWidth)}px`;
  };
  svg.addEventListener("pointermove", (event) => {
    const t = from + (event.clientX - svg.getBoundingClientRect().left - left) / (width - left - right) * (to - from);
    if (rows.length) show(rows.reduce((best, row, n) => Math.abs(row[0] - t) < Math.abs(rows[best][0] - t) ? n : best, 0));
  });
  svg.addEventListener("pointerleave", hide);
  svg.addEventListener("blur", hide);
  svg.addEventListener("keydown", (event) => {
    const way = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (way) { event.preventDefault(); show(tip.hidden ? at : Math.min(Math.max(at + way, 0), rows.length - 1)); }
  });
  if (!bar) { box.replaceChildren(svg, tip); return; }
  // Below, in the same scale: when the firewall measured, and when the internet was gone.
  const strip = drawn("svg", { viewBox: `0 0 ${width} 8`, width, height: 8, "aria-hidden": "true" }, drawn("rect", { x: left, width: width - left - right, y: 0, height: 8, rx: 4, class: "unknown" }));
  rows.forEach((row) => { const start = x(row[0]), end = x(row[0] + step); strip.append(drawn("rect", { x: start, y: 0, width: Math.max(isOutage(row) ? 3 : 1, end - start + .5), height: 8, class: isOutage(row) ? "gone" : "there" })); });
  box.replaceChildren(svg, strip, tip);
}

const whenOf = (t, range) => new Date(t * 1000).toLocaleString(undefined, range === "hour" || range === "day" ? { weekday: "short", hour: "numeric", minute: "2-digit" } : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

const watchWidth = new ResizeObserver((entries) => { for (const { target, contentRect } of entries) if (contentRect.width > 0) drawChart(target, Math.floor(contentRect.width)); });

function chart(shows) {
  const box = h("div", { className: "chart" });
  box.shows = shows;
  watchWidth.disconnect(); // the one of the page before
  watchWidth.observe(box);
  return box;
}

function internetPart() {
  const { rows, step } = dash.series, what = MEASURES[measure], gone = rows.filter(isOutage).length, measured = rows.filter((r) => r[4] > 0).length;
  const box = chart({ series: dash.series, what, range: dashRange, bar: true }), [down, up] = [1, 2].map((n) => rows.reduce((sum, r) => sum + r[n], 0));
  return part("Internet", null, choice("Period", Object.entries(TIMES).map(([key, [text]]) => [key, text]), dashRange, (key) => { dashRange = key; refresh().catch(() => {}); }),
    h("div", { className: "head" }, choice("Show", Object.entries(MEASURES).filter(([key]) => key !== "heat" || rows.some((r) => typeof r[9] === "number")).map(([key, { name }]) => [key, name]), measure, (key) => { measure = key; render(); }),
      what.lines.length > 1 && h("div", { className: "legend" }, what.lines.map(([name, color]) => h("span", {}, h("i", { className: `key ${color}` }), name)))),
    rows.length ? box : h("p", { className: "soft empty" }, "The firewall started measuring just now. The first point appears after a minute."),
    rows.length > 0 && h("dl", { className: "totals" }, [["Data in this period", amount(down + up)], ["Download", amount(down)], ["Upload", amount(up)], ["Internet worked", measured ? `${(Math.floor((1 - gone / measured) * 1000) / 10).toFixed(gone ? 1 : 0)}%` : "Not measured"]]
      .map(([name, value]) => h("div", {}, h("dt", {}, name), h("dd", {}, value)))),
    rows.length > 0 && h("p", { className: "soft" }, gone ? `The internet was gone for about ${lasting(gone * step)}, shown in red in the bar.` : "No outage in this period. Gray in the bar means that nothing was measured."),
    rows.length > 0 && h("details", { className: "reading" }, h("summary", {}, "Show as a table"), h("div", { className: "scroll tall" }, simpleTable(["Time", "Download", "Upload", "Response time", "Packet loss", "Connections", "Processor", "Memory"],
      [...rows].reverse().map((r) => [whenOf(r[0], dashRange), amount(r[1]), amount(r[2]), r[3] === null ? "" : milliseconds(r[3]), r[4] ? percent(r[5] / r[4] * 100) : "", r[6], typeof r[7] === "number" ? percent(r[7]) : "", typeof r[8] === "number" ? percent(r[8]) : ""])))));
}

/* ---------- the dashboard ---------- */

function sparkline(speeds) {
  const width = 280, height = 44, most = Math.max(1e5, ...speeds.flat()), length = 60;
  const line = (i) => speeds.map((pair, n) => `${n ? "L" : "M"}${((length - speeds.length + n) / (length - 1) * width).toFixed(1)} ${(height - 2 - pair[i] / most * (height - 4)).toFixed(1)}`).join("");
  return drawn("svg", { viewBox: `0 0 ${width} ${height}`, class: "spark", preserveAspectRatio: "none", "aria-hidden": "true" }, drawn("path", { d: line(1), class: "line up" }), drawn("path", { d: line(0), class: "line down" }));
}

// Changes every three seconds, so it is drawn by itself and the rest of the page stays as it is.
function liveNow() {
  const now = dash.live;
  if (!now) return h("p", { className: "soft" }, "The firewall is not measuring at the moment.");
  const [down, up] = now.speeds.at(-1) || [0, 0];
  return h("div", { className: "stack" },
    h("div", { className: "now" }, [["Download", "down", down], ["Upload", "up", up]].map(([name, color, bits]) => h("div", {}, h("span", { className: "soft" }, h("i", { className: `key ${color}` }), name), h("strong", {}, speed(bits))))),
    sparkline(now.speeds),
    h("h3", {}, "Response time"),
    h("dl", {}, Object.entries(now.sites).map(([name, ms]) => [h("dt", {}, name), h("dd", { className: ms === null ? "deny" : "" }, ms === null ? "No answer" : milliseconds(ms))])));
}

async function speedTest() {
  testing = true; testProblem = "";
  render();
  try { dash.speedtest = await call("/api/speedtest", {}, false, 45000); } catch (error) { testProblem = error.message; }
  testing = false;
  if (page === "Dashboard") render();
}

function firewallPart() {
  const { machine, series, speedtest } = dash, found = dash.live ? dash.live.ports : [], // before the first settings, no port has a zone
    outside = Object.values(active().interfaces).includes("WAN") ? (name) => active().interfaces[name] === "WAN" : (name) => found.includes(name),
    address = live.interfaces.filter((i) => outside(i.name)).flatMap((i) => i.addresses).map((a) => a.split("/")[0]);
  return part(machine.name, null, h("span", { className: dash.live && dash.live.ports.length ? "allow" : "deny" }, dash.live && dash.live.ports.length ? "Online" : "No internet connection"),
    h("dl", {}, [["Internet port", dash.live && (dash.live.through || dash.live.ports[0]) ? (dash.live.through || dash.live.ports[0]) + (active().failover && dash.live.through === active().failover.backup ? ", the backup" : "") : words(Object.keys(active().interfaces).filter((name) => active().interfaces[name] === "WAN"), "None")], ["Internet address", words(address, "None")], ["Running for", lasting(machine.uptime)], ["Version", machine.version], ["Settings in use", live.confirmed ? `Version ${live.confirmed}` : "None saved yet"],
      ["Data this month", amount(series.month[0] + series.month[1])]].map(([name, value]) => [h("dt", {}, name), h("dd", {}, value)])),
    h("h3", {}, "Right now"), h("div", { id: "now" }, liveNow()),
    h("h3", {}, "Speed test"),
    h("p", { className: "soft", role: "status" }, testing ? "Measuring. This takes about 15 seconds." : speedtest ? `${speed(speedtest.down)} down, ${speed(speedtest.up)} up on ${new Date(speedtest.time * 1000).toLocaleString()}` : "Not measured yet. It uses up to 150 MB of data."),
    testProblem && h("p", { className: "error", role: "alert" }, testProblem),
    h("div", {}, button(testing ? "Measuring…" : "Run speed test", speedTest, "", { disabled: testing })));
}

const nameOf = (address) => {
  const known = [...network, ...draft.reservations, ...leases, ...knownDevices()].find((d) => d.address === address && d.mac), info = draft.device_info.find((d) => d.device === address || known && plainMac(d.device) === plainMac(known.mac));
  if (info) return info.name;
  const saved = [...draft.reservations, ...draft.vpn_devices].find((d) => d.address === address), found = [...knownDevices(), ...network].find((d) => d.address === address);
  return (saved && saved.name) || (found && (found.name || (found.maker && `${found.maker} device`))) || address;
};
const knownDevices = () => (page === "Activity" ? activity && activity.devices_known : page === "Blocked" ? refused && refused.devices_known : dash && dash.devices) || [];
const inside = () => dash.devices.filter((d) => active().interfaces[d.interface] !== "WAN" && (d.interface || d.name));
const siteName = (site) => site || "Not known";

// The largest first, with a bar behind the amount so that they compare at a glance.
function ranking(entries, name, empty, open) {
  if (!entries.length) return h("p", { className: "soft" }, empty);
  const most = Math.max(...entries.map((e) => e[1] + e[2]));
  return h("ol", { className: "ranking" }, entries.map((e) => h("li", {},
    open ? button(name(e[0]), () => open(e[0]), "plain reading") : h("span", {}, name(e[0])), h("span", { className: "soft", title: `${amount(e[1])} down, ${amount(e[2])} up` }, amount(e[1] + e[2])),
    h("div", { className: "meter" }, h("i", { style: `width:${Math.max(1, (e[1] + e[2]) / most * 100).toFixed(1)}%` })))));
}

function dashboardPage() {
  if (!dash) return [h("h1", {}, "Dashboard"), h("section", {}, h("p", { className: "soft" }, offline ? "The firewall does not answer." : "Loading"))];
  const admin = session.role === "Admin", recording = active().activity;
  const online = inside().filter((d) => d.online), stopped = traffic.filter((t) => t.action !== "allow"), sources = {}, from = {}, kinds = {};
  for (const t of stopped) { sources[t.source] = (sources[t.source] || 0) + 1; from[t.source] = t.source_country; }
  for (const d of online) kinds[kindOf(d)] = (kinds[kindOf(d)] || 0) + 1;
  const used = admin && recording && activity, period = TIMES[dashRange][0];
  return [
    h("h1", {}, "Dashboard"),
    live.warnings.concat(fullNetworks()).length > 0 && part("Warnings", null, null, live.warnings.concat(fullNetworks()).map((text) => h("p", { className: "error" }, text))),
    h("div", { className: "columns" }, firewallPart(), internetPart()),
    h("div", { className: "cards" },
      part(`Devices online: ${online.length}`, null, button("All devices", () => go("Devices"), "plain reading"), online.length ? h("div", { className: "scroll" }, simpleTable(["Device", "Network"], online.slice(0, 8).map((d) => [deviceLink(d), networkName(d.interface)]))) : h("p", { className: "soft" }, "No device was seen in your networks."),
        online.length > 8 && h("p", { className: "soft" }, `And ${online.length - 8} more.`)),
      online.length > 0 && part("Kinds of devices", null, null, simpleTable(["Kind", "Online"], Object.entries(kinds).sort((a, b) => b[1] - a[1]))),
      part("Latest alerts", null, button("All alerts", () => go("Alerts"), "plain reading"), simpleTable(["What", "When"], alerts().slice(0, 4).map((a) => [a.what, shortTime(a.time)]), "Nothing happened lately.")),
      used && part("Devices using the most data", null, h("span", { className: "soft" }, period), ranking(used.devices.slice(0, 6), nameOf, "Nothing recorded yet.", (device) => { activityDevice = device; activityRange = dashRange; go("Activity"); })),
      used && part("Top apps", null, h("span", { className: "soft" }, period), ranking(used.apps.slice(0, 6), String, "Nothing recorded yet.")),
      used && part("Top sites", null, h("span", { className: "soft" }, period), ranking(used.sites.slice(0, 6), siteName, "Nothing recorded yet.")),
      admin && !recording && part("Devices, apps and sites", "See which devices, apps and sites use the most data. This is off until you turn it on.", null, h("div", {}, button("Set up activity", () => go("Activity")))),
      part("Ads and trackers blocked today", null, null, !dnsFilter(active()).networks.length ? [h("p", { className: "soft" }, "Ad blocking is off."), canChange() && h("div", {}, button("Set up ad blocking", () => go("Ad blocking")))]
        : !blocked ? h("p", { className: "soft" }, "The filter is starting.") : [h("p", {}, h("strong", { className: "figure" }, blocked.blocked.toLocaleString()), h("span", { className: "soft" }, ` of ${blocked.asked.toLocaleString()} names, ${share(blocked.blocked, blocked.asked)}`)),
          blocked.names.length > 0 && simpleTable(["Most blocked", "Times"], blocked.names.slice(0, 5))]),
      part("Blocked by the rules", null, button("Open the log", () => go("Log"), "plain reading"), simpleTable(["From", "Times"], Object.entries(sources).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([source, times]) => [[nameOf(source), from[source] && [h("br", {}), h("small", {}, countryName(from[source]))]], times]), "Nothing was blocked lately."), Object.values(from).some(Boolean) && countryCredit())),
  ];
}

const networkName = (name) => { const vlan = draft.vlans.find((v) => vlanPort(v) === name); const site = (name || "").startsWith(OPENVPN_SITE) && active().openvpn_sites.find((s) => s.profile.slice(1, 9) === name.slice(4)); return site ? `OpenVPN to ${site.name}` : name === "ipsec0" ? "IPsec" : name === VPN ? "VPN" : name === OPENVPN ? "OpenVPN" : name === IKE ? "VPN (built in)" : vlan ? `VLAN ${vlan.name}` : active().interfaces[name] ? `${active().interfaces[name]} (${name})` : name || ""; };

/* ---------- devices ---------- */

const kindOf = (device) => kindName(deviceKind(device));
const deviceLink = (d) => h("div", { className: "device-link" }, picture(deviceKind(d)), h("div", {}, button(nameOf(d.address), () => { oneDevice = d.address; go("Devices"); }, "plain reading"), nameOf(d.address) !== d.address && h("small", {}, d.address)));
const safeName = (address) => { const name = nameOf(address).replace(/[^A-Za-z0-9-]+/g, "-").slice(0, 28).replace(/^-+|-+$/g, ""); return /^[A-Za-z]/.test(name) ? name : `device-${address.replaceAll(".", "-")}`; };

const blockedDevice = (address, config = draft) => config.isolated_devices.find((d) => covers(d.address, address)) || config.isolated.some((ref) => covers(ref, address));
function blockButton(address, kind = "plain danger") {
  const wide = draft.isolated_devices.find((d) => !isOneDevice(d.address) && covers(d.address, address)) || draft.isolated.some((ref) => covers(ref, address));
  if (wide) return button("Blocked as a group", () => goTo("Templates", "Isolate a device"), "plain", { ariaLabel: `${nameOf(address)}: open the blocked group` });
  if (blockedDevice(address)) return button("Unblock", () => { draft.isolated_devices = draft.isolated_devices.filter((d) => !covers(d.address, address)); save(); }, kind.replace("danger", "").trim(), { ariaLabel: `Unblock ${nameOf(address)}` });
  const name = safeName(address), taken = draft.isolated_devices.some((d) => d.name.toLowerCase() === name.toLowerCase());
  return button("Block", () => { draft.isolated_devices.push({ name: taken ? `device-${address.replaceAll(".", "-")}` : name, address }); save(); }, kind, { ariaLabel: `Block ${nameOf(address)}` });
}
function deviceState(d) {
  const now = blockedDevice(d.address), before = blockedDevice(d.address, active());
  return [h("span", { className: before ? "deny" : d.online ? "allow" : "soft" }, before ? "Blocked" : d.online ? "Online" : "Offline"), Boolean(now) !== Boolean(before) && [h("br", {}), h("small", {}, now ? "will be blocked" : "will be unblocked")]];
}

const FAMILIES = [["Windows", ["windows-pc", "windows-laptop"], "windows-pc"], ["Apple", ["mac", "macbook", "iphone", "ipad", "watch", "apple"], "macbook"], ["Android", ["android"], "android"], ["Linux", ["linux-pc"], "linux-pc"], ["Computers", ["laptop", "computer"], "computer"],
  ["Phones and tablets", ["phone", "tablet"], "phone"], ["TV and play", ["tv", "console", "speaker"], "tv"], ["Home", ["camera", "printer", "smart-home"], "smart-home"], ["Servers", ["server", "storage", "virtual-machine"], "server"], ["Network", ["router", "switch", "access-point"], "access-point"], ["Not known", ["other"], "other"]];
const familyOf = (d) => { const kind = deviceKind(d); return (FAMILIES.find(([, kinds]) => kinds.includes(kind)) || FAMILIES.at(-1))[0]; };

function devicesPage() {
  if (!dash) return [h("h1", {}, "Devices"), h("section", {}, h("p", { className: "soft" }, offline ? "The firewall does not answer." : "Loading"))];
  const figures = activity && session.role === "Admin" && Boolean(active().activity), used = {}, now = (activity && activity.now) || {};
  if (figures) for (const [address, down, up] of activity.devices) used[address] = [down, up];
  const words = filter.Devices.toLowerCase().split(/\s+/).filter(Boolean), all = inside(), networks = [...new Set(all.map((d) => d.interface).filter(Boolean))].sort(), online = all.filter((d) => d.online).length;
  const here = all.filter((d) => (!filter.network || d.interface === filter.network) && (!filter.online || (filter.online === "online") === d.online) && words.every((word) => [nameOf(d.address), d.address, d.mac, d.maker, kindOf(d), networkName(d.interface)].join(" ").toLowerCase().includes(word)));
  const families = FAMILIES.map(([name, , art]) => [name, art, here.filter((d) => familyOf(d) === name).length]).filter(([, , count]) => count);
  if (filter.family && !families.some(([name]) => name === filter.family)) filter.family = "";
  const shown = here.filter((d) => !filter.family || familyOf(d) === filter.family), sum = (d) => used[d.address] ? used[d.address][0] + used[d.address][1] : 0, most = Math.max(1, ...shown.map(sum));
  shown.sort((a, b) => b.online - a.online || sum(b) - sum(a) || nameOf(a.address).localeCompare(nameOf(b.address)));
  const remote = [...draft.vpn_devices, ...(active().vpn_devices || [])].find((d) => d.address === oneDevice);
  const opened = oneDevice && (remote ? { mac: "", maker: "", ...remote, interface: VPN, online: isConnected(remote) } : all.find((d) => d.address === oneDevice) || dash.devices.find((d) => d.address === oneDevice) || { address: oneDevice, name: "", mac: "", maker: "", interface: "", online: false });
  if (!opened) openedPanel = null;
  const row = (d) => {
    const badges = policyBadges(d), name = nameOf(d.address), busy = now[d.address], waits = Boolean(blockedDevice(d.address)) !== Boolean(blockedDevice(d.address, active()));
    return h("tr", { className: `device${d.online ? "" : " away"}${d.address === oneDevice ? " open" : ""}`, onclick: (e) => { if (!e.target.closest("button, a")) showDevice(d.address); } },
      h("td", { className: "who" }, h("div", {}, h("span", { className: "portrait" }, picture(deviceKind(d)), h("i", { className: `presence ${blockedDevice(d.address, active()) ? "stop" : d.online ? "on" : ""}` })), h("div", {}, h("button", { type: "button", className: "name reading", ariaLabel: `Open ${name}`, onclick: () => showDevice(d.address) }, name), h("small", {}, [kindOf(d), d.maker && !name.startsWith(d.maker) ? d.maker : ""].filter(Boolean).join(", "))))),
      h("td", {}, networkName(d.interface), h("small", {}, d.address)),
      h("td", {}, h("span", { className: d.online ? "allow" : "soft" }, d.online ? "Online" : "Offline"), waits && h("small", {}, blockedDevice(d.address) ? "Will be blocked" : "Will be unblocked")),
      figures && h("td", { className: "flow" }, busy ? [h("span", { className: "flow-down" }, speed(busy[0])), h("span", { className: "flow-up" }, speed(busy[1]))] : h("span", { className: "soft" }, "Quiet")),
      figures && h("td", { className: "used" }, sum(d) ? [amount(sum(d)), h("div", { className: "meter" }, h("i", { style: `width:${Math.max(2, sum(d) / most * 100).toFixed(1)}%` }))] : ""),
      h("td", { className: "set" }, h("div", { className: "badges" }, badges.length ? badges : h("span", { className: "soft" }, "Standard"))));
  };
  return [
    h("div", { className: "head" }, h("h1", {}, "Devices"), h("p", { className: "soft", role: "status" }, `${online} online, ${all.length - online} offline`),
      choice("Show as", [["list", "List"], ["map", "Map"]], filter.shape, (value) => { filter.shape = value; render(); })),
    h("div", { className: opened ? "split" : "split alone" },
      filter.shape === "map" ? h("section", {}, networkMap()) : h("section", { className: "list" },
        h("div", { className: "toolbar reading" }, h("div", { className: "find" }, deviceSearch("Devices", "Search by name, address or maker")),
          choice("Status", [["", "All"], ["online", "Online"], ["offline", "Offline"]], filter.online, (value) => { filter.online = value; render(); }),
          networks.length > 1 && h("select", { ariaLabel: "Network", onchange: (e) => { filter.network = e.target.value; render(); } }, h("option", { value: "" }, "All networks"), networks.map((name) => h("option", { value: name, selected: name === filter.network }, networkName(name))))),
        h("div", { className: "families reading", role: "group", ariaLabel: "Kind" }, families.map(([name, art, count]) => h("button", { type: "button", ariaPressed: String(filter.family === name), onclick: () => { filter.family = filter.family === name ? "" : name; render(); } }, picture(art), h("span", {}, h("strong", {}, count), name)))),
        shown.length ? h("div", { className: "scroll" }, h("table", { className: "devices" }, h("thead", {}, h("tr", {}, ["Device", "Network", "Status", ...(figures ? ["Now", "24 hours"] : []), "Settings"].map((t) => h("th", {}, t)))), h("tbody", {}, shown.map(row)))) : h("p", { className: "soft empty" }, all.length ? "No device matches this." : "No device was seen in your networks yet."),
        session.role === "Admin" && !active().activity && h("p", { className: "soft" }, "Speed and data of each device appear here once activity is on. ", button("Set up activity", () => go("Activity"), "plain"))),
      opened && devicePanel(opened, figures, used[oneDevice], now[oneDevice])),
  ];
}

/* ---------- alerts ---------- */

const shortTime = (t) => new Date(t * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

// Networks where DHCP gave out every address.
function fullNetworks() {
  const number = (address) => address.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
  return Object.entries(active().network_services).filter(([, s]) => s.dhcp).filter(([, { dhcp }]) => {
    const [first, last] = [number(dhcp.from), number(dhcp.to)];
    return leases.filter((l) => number(l.address) >= first && number(l.address) <= last).length > last - first;
  }).map(([name, { dhcp }]) => `No free addresses are left on ${networkName(name)}, so new devices cannot connect. Make the range ${dhcp.from} to ${dhcp.to} larger, on the page DHCP and DNS.`);
}

function alerts() {
  const found = events.map(({ time, kind, detail }) => {
    if (kind === "internet_gone") return { time, what: "Internet gone", detail: "None of the test sites answered." };
    if (kind === "internet_back") return { time, what: "Internet back", detail: `It was gone for ${lasting(Number(detail)).toLowerCase()}.` };
    if (kind === "way_gone") return { time, what: "Connection failed", detail: `${detail} has no internet.` };
    if (kind === "way_back") return { time, what: "Connection back", detail: `${detail} has internet again.` };
    if (kind === "hot") return { time, bad: true, what: "Machine too hot", detail: `${detail}. Check its fan and its place.` };
    const [mac, address, port] = JSON.parse(detail);
    return { time, what: "New device", address, detail: `${nameOf(address)} (${[nameOf(address) !== address && address, mac].filter(Boolean).join(", ")}) on ${networkName(port)}` };
  });
  const tried = {}; // one line for each device and decoy, whatever number of ports it tried
  for (const t of traffic.filter((t) => t.rule === "*decoy")) {
    const one = tried[`${t.source} ${t.destination}`] ||= { time: t.time, source: t.source, destination: t.destination, times: 0, ports: new Set() };
    one.times += 1;
    one.ports.add(t.port ? `${t.protocol} ${t.port}` : t.protocol);
  }
  for (const { time, source, destination, times, ports } of Object.values(tried)) {
    const decoy = active().decoys.find((d) => d.address === destination), some = [...ports];
    found.push({ time, bad: true, address: source, what: "Decoy touched", detail: `${nameOf(source)}${nameOf(source) !== source ? ` (${source})` : ""} tried ${decoy ? decoy.name : destination}, ${times === 1 ? "once" : `${times} times`}: ${some.slice(0, 8).join(", ")}${some.length > 8 ? ` and ${some.length - 8} more` : ""}` });
  }
  return found.sort((a, b) => b.time - a.time);
}

function alertsPage() {
  const list = alerts();
  return [
    h("h1", {}, "Alerts"),
    fullNetworks().length > 0 && part("Now", null, null, fullNetworks().map((text) => h("p", { className: "error" }, text))),
    part("What happened", "New devices, internet outages and touched decoys.", null,
      simpleTable(["When", "What", "Details", ""], list.slice(0, 100).map((a) => [shortTime(a.time), h("span", { className: a.bad ? "deny" : "" }, a.what), a.detail, a.address && button("Show device", () => { oneDevice = a.address; go("Devices"); }, "plain reading", { ariaLabel: `Show device ${a.address}` })]), "Nothing happened yet.")),
    ...noticeParts(),
    part("Decoy addresses", "A decoy is an address where no device is. It answers a ping and nothing else. Nobody has a reason to use it, so a device that tries it is looking around in your network, for example because of malware.",
      Object.values(draft.interface_addresses).some((a) => a.address) && button("Add decoy", () => edit("decoys")),
      table("decoys", [["Name", (d) => d.name], ["Address", (d) => d.address]], "No decoy.")),
  ];
}

/* ---------- activity ---------- */

const watched = (config = draft) => ({ networks: [], days: 7, ...config.activity });
const setWatched = (changes) => { const now = { ...watched(), ...changes }; draft.activity = now.networks.length ? { networks: [...now.networks].sort(), days: now.days } : null; save(); };

function activityPage() {
  const now = watched(), before = watched(active()), on = before.networks.length > 0, names = Object.keys(draft.network_services).concat(vpnOn() ? [VPN] : []).sort();
  const pick = (device) => { activityDevice = device; activity = null; refresh().catch(() => {}); render(); };
  const known = activity && activity.devices_known.find((d) => d.address === activityDevice), times = Object.entries(TIMES).filter(([, [, hours]]) => hours <= before.days * 24);
  const period = choice("Period", times.map(([key, [text]]) => [key, text]), activityRange, (key) => { activityRange = key; refresh().catch(() => {}); });
  const total = activity ? activity.by_hour.reduce((sum, row) => sum + row[1] + row[2], 0) : 0;
  const everyHour = () => {
    const known = new Map(activity.by_hour.map((row) => [row[0], row])), rows = [];
    for (let t = activity.from; t <= activity.to; t += 3600) rows.push([...(known.get(t) || [t, 0, 0]), null, 0, 0, 0]);
    return rows;
  };
  const loading = h("section", {}, h("p", { className: "soft" }, offline ? "The firewall does not answer." : "Loading"));
  const hours = [];
  for (const [hour, site, down, up] of activity && activity.hours || []) hours.push([new Date(hour * 1000).toLocaleString(undefined, { weekday: "short", month: "short", day: "numeric", hour: "numeric" }), siteName(site), amount(down), amount(up)]);
  const missing = names.filter((name) => name !== VPN && !now.networks.includes(name));
  return [
    h("div", { className: "head" }, h("h1", {}, activityDevice && on ? nameOf(activityDevice) : "Activity"), on && period),
    on && activityDevice && h("div", { className: "choices" }, button("Back to all devices", () => pick(null)), h("p", { className: "soft" }, [activityDevice, known && known.mac, known && known.maker, known && networkName(known.interface)].filter(Boolean).join(", "))),
    on && !activityDevice && missing.length > 0 && h("div", { className: "notice" }, h("p", {}, `Not recorded: ${missing.map(networkName).join(", ")}. Devices there do not appear on this page.`),
      button(missing.length === 1 ? "Record it too" : "Record them too", () => setWatched({ networks: [...new Set([...watched().networks, ...missing])] }))),
    on && (!activity ? loading : [
      !activityDevice && part("Devices", "Choose a device to see its sites hour by hour.", null, activity.devices.length ? simpleTable(["Device", "Address", "Download", "Upload", "Last active"], activity.devices.map(([address, down, up, , last]) => [
        button(nameOf(address), () => pick(address), "plain reading"), address, amount(down), amount(up), Date.now() / 1000 - last < 7200 ? "Less than 2 hours ago" : new Date(last * 1000).toLocaleString(undefined, { weekday: "short", hour: "numeric" })])) : h("p", { className: "soft" }, "Nothing recorded yet. The first entries appear about two minutes after a device uses the internet.")),
      activity.by_hour.length > 2 && part("Traffic", null, h("div", { className: "legend" }, MEASURES.traffic.lines.map(([name, color]) => h("span", {}, h("i", { className: `key ${color}` }), name))),
        chart({ series: { step: 3600, from: activity.from, to: activity.to, rows: everyHour() }, what: MEASURES.traffic, range: activityRange })),
      !activityDevice && part("Apps", null, null, simpleTable(["App", "Data", "Download", "Upload", "Used most by", "Devices"], activity.apps.map(([app, down, up, devices, , who, most]) => [
        app, `${amount(down + up)} (${share(down + up, total)})`, amount(down), amount(up), [button(nameOf(who), () => pick(who), "plain reading"), ` ${share(most, down + up)}`], devices]), "No known app in this period.")),
      h("div", { className: "columns even" }, activityDevice && part("Apps", null, null, ranking(activity.apps.slice(0, 12), String, "No known app in this period.")), part("Sites", null, null, ranking(activity.sites.slice(0, 12), siteName, "Nothing in this period."))),
      activityDevice && part("Hour by hour", null, null, simpleTable(["Hour", "Site", "Download", "Upload"], hours, "Nothing in this period.")),
    ]),
    !(on && activityDevice) && part("Networks", "Off until you turn it on. The firewall then notes for each device which sites it uses, and how much data. Only admins can see this.", null,
      h("p", { className: "notice" }, "Tell the people who use these networks. In many places you must, and guests and workers may have a right to say no."),
      names.length ? simpleTable(["Network", "Zone", "Record activity"], names.map((name) => [networkName(name), zoneOf(name),
        h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `Record activity on ${name}`, checked: now.networks.includes(name), onchange: (e) => setWatched({ networks: toggled(watched().networks, name, e.target.checked) }) }),
          now.networks.includes(name) ? "On" : "Off", now.networks.includes(name) !== before.networks.includes(name) && h("small", { className: "soft" }, "not applied yet"))])) : h("p", { className: "soft" }, "First turn on DNS for a network, on the page DHCP and DNS."),
      now.networks.length > 0 && field("Delete records after", h("select", { ariaLabel: "Delete records after", onchange: (e) => setWatched({ days: Number(e.target.value) }) }, [[1, "1 day"], [7, "7 days"], [30, "30 days"]].map(([days, text]) => h("option", { value: days, selected: now.days === days }, text)))),
      h("p", { className: "soft" }, "The firewall sees the name of a site, not the pages, searches or messages, because those are encrypted. Apps are recognized by the sites they use, so they are a good guess. Traffic of a device with its own VPN appears under “Not known”.")),
  ].flat();
}

/* ---------- blocked ---------- */

let refusedRange = "day", certificate = null;
const targetOf = (r) => r.name || r.address, BLOCKED_COLUMNS = ["Time", "Device", "Address of the device", "Site or address", "Service", "Blocked by", "Times"];
const blockedLine = (r) => [new Date(r.last * 1000).toLocaleString(), nameOf(r.device), r.device, r.name && r.address ? `${r.name} (${r.address})` : targetOf(r), r.port === "DNS" ? "Name lookup" : r.port, reasonOf(r.why, r.device)[0], r.times];

function mostOf(rows, key) {
  const sums = new Map();
  for (const row of rows) sums.set(key(row), (sums.get(key(row)) || 0) + row.times);
  return [...sums].sort((a, b) => b[1] - a[1]).slice(0, 8);
}

function blockedPage() {
  const before = active().blocked, all = refused ? refused.rows : [], reasons = [...new Set(all.map((r) => reasonOf(r.why, r.device)[0]))].sort();
  if (filter.why && !reasons.includes(filter.why)) filter.why = "";
  const shown = searched(all, "Blocked", blockedLine).filter((r) => !filter.why || reasonOf(r.why, r.device)[0] === filter.why);
  const contact = draft.block_page ? draft.block_page.contact : "", problem = h("p", { className: "error", role: "alert" });
  const times = Object.entries(TIMES).filter(([, [, hours]]) => before && hours <= before.days * 24);
  return [
    h("div", { className: "head" }, h("h1", {}, "Blocked"), before && choice("Period", times.map(([key, [text]]) => [key, text]), refusedRange, (key) => { refusedRange = key; refresh().catch(() => {}); })),
    before && (!refused ? h("section", {}, h("p", { className: "soft" }, offline ? "The firewall does not answer." : "Loading")) : [
      all.length > 0 && h("div", { className: "columns even" },
        part("Most blocked sites", null, null, simpleTable(["Site or address", "Times"], mostOf(all, targetOf))),
        part("Devices", null, null, simpleTable(["Device", "Times"], mostOf(all, (r) => nameOf(r.device))))),
      part("What was blocked", "Choose a reason to open the setting behind it.", null,
        h("div", { className: "filters reading" },
          field("Search", deviceSearch("Blocked", "Site, device, reason…")),
          field("Blocked by", h("select", { ariaLabel: "Blocked by", onchange: (e) => { filter.why = e.target.value; render(); } }, h("option", { value: "" }, "Everything"), reasons.map((text) => h("option", { value: text, selected: filter.why === text }, text)))),
          h("div", { className: "tools" }, button("Export", () => saveFile(new Blob([csv([BLOCKED_COLUMNS, ...shown.map(blockedLine)])], { type: "text/csv" }), `firewall-blocked-${new Date().toISOString().slice(0, 10)}.csv`), "", { disabled: !shown.length }))),
        h("p", { className: "soft", role: "status" }, `${shown.length === 1 ? "1 entry" : `${shown.length} entries`}${shown.length > MOST_ROWS ? `. The newest ${MOST_ROWS} are shown, the export has all` : ""}.`),
        simpleTable(["Time", "Device", "Site or address", "Service", "Blocked by", "Times", ""], shown.slice(0, MOST_ROWS).map((r) => {
          const [time, device, address, , service, , count] = blockedLine(r);
          return [time, device === address ? address : [device, h("br", {}), h("small", {}, address)], r.name && r.address ? [r.name, h("br", {}), h("small", {}, r.address)] : targetOf(r), service, reasonLink(r.why, r.device), count,
            r.port === "DNS" && allowCell(r.name, r.device, r.why)];
        }), all.length ? "Nothing matches this filter." : "Nothing was blocked in this period. New entries appear within about a minute.")),
    ]),
    part("Records", "Off until you turn it on. The firewall then notes what it blocked for the devices inside: when, which device, which site or address, and why. Only admins can see this.", null,
      h("p", { className: "notice" }, "Tell the people who use these networks. In many places you must."),
      h("label", { className: "check" }, h("input", { type: "checkbox", checked: Boolean(draft.blocked), onchange: (e) => { draft.blocked = e.target.checked ? { days: 7 } : null; save(); } }), "Keep records of what was blocked", !same(draft.blocked, before) && h("small", { className: "soft" }, "not applied yet")),
      draft.blocked && field("Delete records after", h("select", { ariaLabel: "Delete blocked records after", onchange: (e) => { draft.blocked = { days: Number(e.target.value) }; save(); } }, [[1, "1 day"], [7, "7 days"], [30, "30 days"]].map(([days, text]) => h("option", { value: days, selected: draft.blocked.days === days }, text)))),
      h("p", { className: "soft" }, "For an https site, the firewall sees the name, not the full address of the page. Without a known name, you see the IP address. Tries within 10 seconds count once, and during a flood some are left out.")),
    part("Page for blocked sites", "Shows a page with your message in the browser, instead of “can’t reach this page”.", null,
      takenNote("page"),
      h("label", { className: "check" }, h("input", { type: "checkbox", checked: Boolean(draft.block_page), onchange: (e) => { draft.block_page = e.target.checked ? { contact: "", https: false } : null; save(); } }), "Show a page for blocked sites", !same(draft.block_page, active().block_page) && h("small", { className: "soft" }, "not applied yet")),
      draft.block_page && [
        field("Whom to contact", input("contact", { value: contact, maxLength: 200, placeholder: "the person who runs this network", onchange: async (e) => {
          const next = { ...draft.block_page, contact: e.target.value.trim() };
          try { await call("/api/preview", { config: { ...draft, block_page: next } }); draft.block_page = next; save(); } catch (error) { problem.textContent = error.message; }
        } }), "A name, phone number or email address. Everyone on your networks can read it"), problem,
        h("div", { className: "preview", role: "img", ariaLabel: "Preview of the page" }, h("strong", {}, "This site is blocked"), h("p", {}, h("strong", {}, "tiktok.com"), " is blocked by the firewall of this network."), h("p", {}, `If you think this is a mistake, contact ${contact || "the person who runs this network"}.`), h("small", {}, "Your device: 192.168.60.194")),
        h("label", { className: "check" }, h("input", { type: "checkbox", checked: Boolean(draft.block_page.https), onchange: (e) => { draft.block_page = { ...draft.block_page, https: e.target.checked }; save(); } }), "Show it for https sites too, with a certificate"),
        draft.block_page.https && h("p", { className: "notice" }, "This needs a certificate from this firewall on every device. Install it only on your own devices, not on those of guests. Whoever steals its key from this firewall could imitate any site for those devices. A device without the certificate shows a security warning instead of the page. The firewall uses it only for blocked sites and does not read other https traffic."),
        draft.block_page.https && (certificate && certificate.certificate && active().block_page && active().block_page.https ? [
          h("div", {}, button("Download the certificate", () => saveFile(new Blob([certificate.certificate], { type: "application/x-x509-ca-cert" }), "firewall-block-page.crt"))),
          h("p", {}, "On Windows, open the file on the device. Choose Install Certificate, Current User, “Place all certificates in the following store”, Browse, and “Trusted Root Certification Authorities”. Then restart the browser. To undo it, delete “Firewall, page for blocked sites” there again: open certmgr.msc from the Start menu."),
          h("p", { className: "soft" }, "Fingerprint (SHA-256): ", h("code", {}, certificate.fingerprint))] : h("p", { className: "soft" }, "Apply this first. The certificate then appears here.")),
      ],
      h("p", { className: "soft" }, "It works for http addresses, and for https sites where the browser tries http by itself after https fails. Sites that insist on https, such as YouTube and Facebook, and most apps still show their own error. Ads just stay away, without a page.")),
  ].flat();
}
