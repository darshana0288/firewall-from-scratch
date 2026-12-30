"use strict";
// The pages Dashboard and Activity. app.js holds the helpers that they use and the frame around them.

const TIMES = { hour: ["1 hour", 1], day: ["1 day", 24], week: ["1 week", 168], month: ["1 month", 720] };
let dash = null, dashRange = "day", measure = "traffic", testing = false, testProblem = "";
let activity = null, activityRange = "day", activityDevice = null;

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
  const { step, from, to, rows } = dash.series, what = MEASURES[measure], height = width < 600 ? 260 : 400, left = 62, right = 12, top = 10, bottom = 26;
  const covered = (row) => Math.max(60, Math.min(step, to - row[0]));
  const lines = what.lines.map(([name, color, value]) => ({ name, color, points: rows.map((row) => [row[0], value(row, covered(row))]).filter((p) => p[1] !== null) }));
  const highest = Math.max(what.least, ...lines.flatMap((line) => line.points.map((p) => p[1])));
  const most = Math.min(what.most || Infinity, roundAbove(highest));
  const x = (t) => left + (Math.min(Math.max(t, from), to) - from) / (to - from) * (width - left - right), y = (value) => top + (1 - value / most) * (height - top - bottom);
  const svg = drawn("svg", { viewBox: `0 0 ${width} ${height}`, width, height, tabindex: 0, role: "img", "aria-label": `${what.name}, ${TIMES[dashRange][0]}. The table below has the numbers. With the arrow keys you can read each point.` });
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
    tip.replaceChildren(h("strong", {}, whenOf(row[0])), ...lines.map(({ name, color, points }) => {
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
  // Below, in the same scale: when the firewall measured, and when the internet was gone.
  const strip = drawn("svg", { viewBox: `0 0 ${width} 8`, width, height: 8, "aria-hidden": "true" }, drawn("rect", { x: left, width: width - left - right, y: 0, height: 8, rx: 4, class: "unknown" }));
  rows.forEach((row) => { const start = x(row[0]), end = x(row[0] + step); strip.append(drawn("rect", { x: start, y: 0, width: Math.max(isOutage(row) ? 3 : 1, end - start + .5), height: 8, class: isOutage(row) ? "gone" : "there" })); });
  box.replaceChildren(svg, strip, tip);
}

const whenOf = (t) => new Date(t * 1000).toLocaleString(undefined, dashRange === "hour" || dashRange === "day" ? { weekday: "short", hour: "numeric", minute: "2-digit" } : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

const watchWidth = new ResizeObserver((entries) => { for (const { target, contentRect } of entries) if (contentRect.width > 0 && dash) drawChart(target, Math.floor(contentRect.width)); });

function internetPart() {
  const { rows, step } = dash.series, what = MEASURES[measure], gone = rows.filter(isOutage).length;
  const box = h("div", { className: "chart" });
  watchWidth.disconnect();
  watchWidth.observe(box);
  return part("Internet", null, choice("Period", Object.entries(TIMES).map(([key, [text]]) => [key, text]), dashRange, (key) => { dashRange = key; refresh().catch(() => {}); }),
    h("div", { className: "head" }, choice("Show", Object.entries(MEASURES).map(([key, { name }]) => [key, name]), measure, (key) => { measure = key; render(); }),
      what.lines.length > 1 && h("div", { className: "legend" }, what.lines.map(([name, color]) => h("span", {}, h("i", { className: `key ${color}` }), name)))),
    rows.length ? box : h("p", { className: "soft empty" }, "The firewall started measuring just now. The first point appears after a minute."),
    rows.length > 0 && h("p", { className: "soft" }, gone ? `The internet was gone for about ${lasting(gone * step)}, shown in red in the bar.` : "No outage in this period. Gray in the bar means that nothing was measured."),
    rows.length > 0 && h("details", { className: "reading" }, h("summary", {}, "Show as a table"), h("div", { className: "scroll tall" }, simpleTable(["Time", "Download", "Upload", "Response time", "Packet loss", "Connections"],
      [...rows].reverse().map((r) => [whenOf(r[0]), amount(r[1]), amount(r[2]), r[3] === null ? "" : milliseconds(r[3]), r[4] ? percent(r[5] / r[4] * 100) : "", r[6]])))));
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
  const { machine, series, speedtest } = dash, address = live.interfaces.filter((i) => active().interfaces[i.name] === "WAN").flatMap((i) => i.addresses).map((a) => a.split("/")[0]);
  return part(machine.name, null, h("span", { className: dash.live && dash.live.ports.length ? "allow" : "deny" }, dash.live && dash.live.ports.length ? "Online" : "No internet connection"),
    h("dl", {}, [["Internet address", words(address, "None")], ["Running for", lasting(machine.uptime)], ["Version", machine.version], ["Settings in use", live.confirmed ? `Version ${live.confirmed}` : "None saved yet"],
      ["Data this month", amount(series.month[0] + series.month[1])]].map(([name, value]) => [h("dt", {}, name), h("dd", {}, value)])),
    h("h3", {}, "Right now"), h("div", { id: "now" }, liveNow()),
    h("h3", {}, "Speed test"),
    h("p", { className: "soft", role: "status" }, testing ? "Measuring. This takes about 15 seconds." : speedtest ? `${speed(speedtest.down)} down, ${speed(speedtest.up)} up on ${new Date(speedtest.time * 1000).toLocaleString()}` : "Not measured yet. It uses up to 150 MB of data."),
    testProblem && h("p", { className: "error", role: "alert" }, testProblem),
    h("div", {}, button(testing ? "Measuring…" : "Run speed test", speedTest, "", { disabled: testing })));
}

const nameOf = (address) => {
  const saved = [...draft.reservations, ...draft.vpn_devices].find((d) => d.address === address), found = knownDevices().find((d) => d.address === address);
  return (saved && saved.name) || (found && (found.name || (found.maker && `${found.maker} device`))) || address;
};
const knownDevices = () => (page === "Activity" ? activity && activity.devices_known : dash && dash.devices) || [];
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
  const admin = session.role === "Admin", recording = active().activity, inside = dash.devices.filter((d) => active().interfaces[d.interface] !== "WAN" && (d.interface || d.name));
  const online = inside.filter((d) => d.online), stopped = traffic.filter((t) => t.action !== "allow"), sources = {};
  for (const t of stopped) sources[t.source] = (sources[t.source] || 0) + 1;
  const used = admin && recording && activity, period = TIMES[dashRange][0];
  return [
    h("h1", {}, "Dashboard"),
    live.warnings.length > 0 && part("Warnings", null, null, live.warnings.map((text) => h("p", { className: "error" }, text))),
    h("div", { className: "columns" }, firewallPart(), internetPart()),
    h("div", { className: "cards" },
      part(`Devices online: ${online.length}`, null, null, online.length ? h("div", { className: "scroll" }, simpleTable(["Device", "Network"], online.slice(0, 8).map((d) => [[nameOf(d.address), nameOf(d.address) !== d.address && [h("br", {}), h("small", {}, d.address)]], networkName(d.interface)]))) : h("p", { className: "soft" }, "No device was seen in your networks."),
        online.length > 8 && h("p", { className: "soft" }, `And ${online.length - 8} more.`)),
      used && part("Devices using the most data", null, h("span", { className: "soft" }, period), ranking(used.devices.slice(0, 6), nameOf, "Nothing recorded yet.", (device) => { activityDevice = device; activityRange = dashRange; go("Activity"); })),
      used && part("Top apps", null, h("span", { className: "soft" }, period), ranking(used.apps.slice(0, 6), String, "Nothing recorded yet.")),
      used && part("Top sites", null, h("span", { className: "soft" }, period), ranking(used.sites.slice(0, 6), siteName, "Nothing recorded yet.")),
      admin && !recording && part("Devices, apps and sites", "See which devices, apps and sites use the most data. This is off until you turn it on.", null, h("div", {}, button("Set up activity", () => go("Activity")))),
      part("Ads and trackers blocked today", null, null, !dnsFilter(active()).networks.length ? [h("p", { className: "soft" }, "Ad blocking is off."), canChange() && h("div", {}, button("Set up ad blocking", () => go("Ad blocking")))]
        : !blocked ? h("p", { className: "soft" }, "The filter is starting.") : [h("p", {}, h("strong", { className: "figure" }, blocked.blocked.toLocaleString()), h("span", { className: "soft" }, ` of ${blocked.asked.toLocaleString()} names, ${share(blocked.blocked, blocked.asked)}`)),
          blocked.names.length > 0 && simpleTable(["Most blocked", "Times"], blocked.names.slice(0, 5))]),
      part("Blocked by the rules", null, button("Open the log", () => go("Log"), "plain reading"), simpleTable(["From", "Times"], Object.entries(sources).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([source, times]) => [nameOf(source), times]), "Nothing was blocked lately."))),
  ];
}

const networkName = (name) => { const vlan = draft.vlans.find((v) => vlanPort(v) === name); return name === VPN ? "VPN" : vlan ? `VLAN ${vlan.name}` : active().interfaces[name] ? `${active().interfaces[name]} (${name})` : name || ""; };

/* ---------- activity ---------- */

const watched = (config = draft) => ({ networks: [], days: 7, ...config.activity });
const setWatched = (changes) => { const now = { ...watched(), ...changes }; draft.activity = now.networks.length ? { networks: [...now.networks].sort(), days: now.days } : null; save(); };

function activityPage() {
  const now = watched(), before = watched(active()), on = before.networks.length > 0, names = Object.keys(draft.network_services).concat(vpnOn() ? [VPN] : []).sort();
  const pick = (device) => { activityDevice = device; activity = null; refresh().catch(() => {}); render(); };
  const known = activity && activity.devices_known.find((d) => d.address === activityDevice), times = Object.entries(TIMES).filter(([, [, hours]]) => hours <= before.days * 24);
  const period = choice("Period", times.map(([key, [text]]) => [key, text]), activityRange, (key) => { activityRange = key; refresh().catch(() => {}); });
  const loading = h("section", {}, h("p", { className: "soft" }, offline ? "The firewall does not answer." : "Loading"));
  const hours = [];
  for (const [hour, site, down, up] of activity && activity.hours || []) hours.push([new Date(hour * 1000).toLocaleString(undefined, { weekday: "short", month: "short", day: "numeric", hour: "numeric" }), siteName(site), amount(down), amount(up)]);
  return [
    h("div", { className: "head" }, h("h1", {}, activityDevice && on ? nameOf(activityDevice) : "Activity"), on && period),
    on && activityDevice && h("div", { className: "choices" }, button("Back to all devices", () => pick(null)), h("p", { className: "soft" }, [activityDevice, known && known.mac, known && known.maker, known && networkName(known.interface)].filter(Boolean).join(", "))),
    on && (!activity ? loading : [
      !activityDevice && part("Devices", "Choose a device to see its sites hour by hour.", null, activity.devices.length ? simpleTable(["Device", "Address", "Download", "Upload", "Last active"], activity.devices.map(([address, down, up, , last]) => [
        button(nameOf(address), () => pick(address), "plain reading"), address, amount(down), amount(up), Date.now() / 1000 - last < 7200 ? "Less than 2 hours ago" : new Date(last * 1000).toLocaleString(undefined, { weekday: "short", hour: "numeric" })])) : h("p", { className: "soft" }, "Nothing recorded yet. The first entries appear about two minutes after a device uses the internet.")),
      h("div", { className: "columns even" }, part("Apps", null, null, ranking(activity.apps.slice(0, 12), String, "No known app in this period.")), part("Sites", null, null, ranking(activity.sites.slice(0, 12), siteName, "Nothing in this period."))),
      activityDevice && part("Hour by hour", null, null, simpleTable(["Hour", "Site", "Download", "Upload"], hours, "Nothing in this period.")),
    ]),
    !(on && activityDevice) && part("Networks", "Off until you turn it on. The firewall then notes for each device which sites it uses, and how much data. Only admins can see this.", null,
      h("p", { className: "notice" }, "Tell the people who use these networks. In many places you must, and guests and workers may have a right to say no."),
      names.length ? simpleTable(["Network", "Zone", "Record activity"], names.map((name) => [networkName(name), zoneOf(name),
        h("label", { className: "check" }, h("input", { type: "checkbox", ariaLabel: `Record activity on ${name}`, checked: now.networks.includes(name), onchange: (e) => setWatched({ networks: toggled(now.networks, name, e.target.checked) }) }),
          now.networks.includes(name) ? "On" : "Off", now.networks.includes(name) !== before.networks.includes(name) && h("small", { className: "soft" }, "not applied yet"))])) : h("p", { className: "soft" }, "First turn on DNS for a network, on the page DHCP and DNS."),
      now.networks.length > 0 && field("Delete records after", h("select", { ariaLabel: "Delete records after", onchange: (e) => setWatched({ days: Number(e.target.value) }) }, [[1, "1 day"], [7, "7 days"], [30, "30 days"]].map(([days, text]) => h("option", { value: days, selected: now.days === days }, text)))),
      h("p", { className: "soft" }, "The firewall sees the name of a site, not the pages, searches or messages, because those are encrypted. Apps are recognized by the sites they use, so they are a good guess. Traffic of a device with its own VPN appears under “Not known”.")),
  ].flat();
}
