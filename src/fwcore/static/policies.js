"use strict";
/* Everything that is set for one device, network templates, VPN services and the terminal. */

/* ---------- what is set for one device ---------- */

// A group, range or saved name that a device is in, or the device itself.
const refsFor = (refs, address) => refs.filter((ref) => covers(ref, address));
const own = (refs, address) => refsFor(refs, address).filter(isOneDevice);

// Entries of a kind that count for this device: the ones for it alone, and the ones for more devices.
const entriesFor = (kind, address, refsOf) => draft[kind].filter((item) => refsFor(refsOf(item), address).length);
const slowFor = (address) => entriesFor("friction", address, slowDevices);
const limitsFor = (address) => entriesFor("limits", address, (l) => l.devices || []);
const networkOf = (address) => (dash && dash.devices.find((d) => d.address === address) || network.find((d) => d.address === address) || {}).interface || "";

// The template that counts for a device: its own, then one of its group or range, then the one of its network.
function templateFor(address, config = draft) {
  const list = config.network_templates, one = (t) => own(t.devices || [], address).length, more = (t) => refsFor(t.devices || [], address).length, port = networkOf(address);
  const found = list.find(one) || list.find(more) || list.find((t) => (t.networks || []).includes(port));
  if (!found) return null;
  return { template: found, through: one(found) ? "" : more(found) ? refsFor(found.devices, address)[0] : port };
}

// Takes one device out of an entry. An entry for nobody goes away.
function takeOut(kind, name, address) {
  const item = draft[kind].find((other) => other.name === name);
  if (!item) return;
  const key = kind === "address_groups" ? "members" : "devices", rest = (item[key] || slowDevices(item)).filter((ref) => !(isOneDevice(ref) && covers(ref, address)));
  if (rest.length || (item.networks || []).length || ["network_templates", "address_groups"].includes(kind)) { item[key] = rest; if (kind === "friction") delete item.address; }
  else draft[kind] = draft[kind].filter((other) => other !== item);
}
const drop = (kind, name, address) => { takeOut(kind, name, address); save(); };
const editNamed = (kind, name) => { const at = draft[kind].findIndex((item) => item.name === name); return kind === "network_templates" ? editTemplate(at) : edit(kind, at); };

// Each device has one entry of these, so that nobody adds the same thing again and again.
const ONCE = { friction: ["Friction Mode", (d) => slowDevices(d)], limits: ["a speed limit", (l) => [...(l.devices || []), ...(l.networks || [])]] };
function refuseTwice(kind, item, old) {
  if (!ONCE[kind]) return;
  const [what, refsOf] = ONCE[kind], before = old ? refsOf(old) : [];
  for (const other of draft[kind]) {
    if (other === old) continue;
    const twice = refsOf(item).filter((ref) => !before.includes(ref)).find((ref) => refsOf(other).some((has) => has === ref || isOneDevice(ref) && isOneDevice(has) && covers(has, MAC.test(ref) ? (allDevices().find((d) => d.mac === plainMac(ref)) || {}).address || ref : ref)));
    if (twice) throw new Error(`${shownDevice(twice)} has ${what} already, in “${other.name}”. Close this and change “${other.name}” instead, so that it is set only once.`);
  }
}
function doubles(kind) {
  const [what, refsOf] = ONCE[kind], seen = {}, found = [];
  for (const item of draft[kind]) for (const ref of refsOf(item)) { seen[ref] = [...(seen[ref] || []), item.name]; }
  for (const [ref, names] of Object.entries(seen)) if (names.length > 1) found.push(h("p", { className: "notice" }, `${shownDevice(ref)} has ${what} ${names.length} times: ${names.join(", ")}. `,
    button(`Keep only “${names[0]}”`, () => { names.slice(1).forEach((name) => {
      const item = draft[kind].find((other) => other.name === name);
      if (!item) return;
      const devices = refsOf(item).filter((each) => each !== ref);
      if (!devices.length) draft[kind] = draft[kind].filter((other) => other !== item);
      else if ((item.networks || []).includes(ref)) item.networks = item.networks.filter((each) => each !== ref);
      else { item.devices = (item.devices || [item.address]).filter((each) => each !== ref); delete item.address; }
    }); save(); }, "plain")));
  return found;
}

const speeds = (l) => [l.down && `${l.down} Mbit/s down`, l.up && `${l.up} Mbit/s up`].filter(Boolean).join(", ") + (l.together ? ", shared" : "");
const slowText = (f) => `${slowSites(f).length ? slowSites(f).join(", ") : "Everything"}, ${f.schedule ? shownSchedule(f.schedule) : "always"}`;

// Small labels for what is special about a device.
function policyBadges(d) {
  const found = [], add = (text, tone = "") => found.push(h("span", { className: `badge ${tone}` }, text)), template = templateFor(d.address);
  if (blockedDevice(d.address)) add("Blocked", "stop");
  if (slowFor(d.address).length) add("Friction Mode", "wait");
  if (template) add(template.template.name, "act");
  if (limitsFor(d.address).length || draft.limits.some((l) => (l.networks || []).includes(d.interface))) add("Speed limit");
  const placed = placedVlan(d);
  if (placed && placed.vlan !== d.interface) add(`Moves to ${(vlanAt(placed.vlan) || { name: placed.vlan }).name}`, "act");
  if (draft.reservations.some((r) => r.address === d.address)) add("Fixed IP");
  if (own(dnsFilter().skip, d.address).length) add("No ad filter");
  return found;
}

/* ---------- the panel of one device ---------- */

// One setting: what it is, how it stands now, and next to it what changes it or takes it back.
const setting = (title, state, tools, { note = "", on = false } = {}) => h("div", { className: "setting", "data-at": `setting:${title}` }, h("div", {}, h("strong", {}, title), h("span", { className: on ? "state on" : "state" }, state), note && h("small", {}, note)), h("div", { className: "tools" }, tools));
const small = (text, use, label, kind = "") => button(text, use, `small ${kind}`.trim(), { ariaLabel: label });
const notYet = (key, pick) => !same(pick(draft[key]), pick(active()[key])) ? "Not applied yet" : "";

function deviceSettings(d) {
  const { address } = d, name = nameOf(address), rows = [], group = (ref) => draft.address_groups.some((g) => g.name === ref);
  const blockedBy = draft.isolated_devices.filter((e) => covers(e.address, address)), wide = blockedBy.find((e) => !isOneDevice(e.address)) || draft.isolated.some((ref) => covers(ref, address));
  const mineOf = (kind, refsOf) => (list) => list.filter((e) => refsFor(refsOf(e), address).length);
  rows.push(setting("Internet and other networks", blockedBy.length || wide ? "Blocked" : "Allowed by your rules", blockButton(address, "small danger"),
    { on: Boolean(blockedBy.length || wide), note: notYet("isolated_devices", mineOf("isolated_devices", (e) => [e.address])) || (blockedBy.length ? "It still reaches devices in its own network" : "") }));

  const fixed = draft.reservations.findIndex((r) => r.address === address || d.mac && plainMac(r.mac) === plainMac(d.mac)), kept = fixed >= 0 && draft.reservations[fixed];
  const dhcp = draft.network_services[d.interface] && draft.network_services[d.interface].dhcp;
  rows.push(setting("IP address", kept ? `Always ${kept.address}` : address, kept
    ? [small("Change", () => edit("reservations", draft.reservations.findIndex((r) => r.name === kept.name)), `Change the fixed address of ${name}`), small("Release", () => { draft.reservations = draft.reservations.filter((r) => r.name !== kept.name); save(); }, `Release the fixed address of ${name}`, "danger")]
    : d.mac && small("Always this address", () => edit("reservations", null, { name: safeName(address), mac: d.mac, address }), `Always give ${name} this address`),
  { on: Boolean(kept), note: notYet("reservations", (list) => list.filter((r) => r.address === address || d.mac && plainMac(r.mac) === plainMac(d.mac))) || (kept ? "Release lets it get any free address again" : dhcp ? "The firewall gave it out, and it can change" : "") }));

  rows.push(vlanSetting(d));

  const slow = slowFor(address), slowNote = notYet("friction", mineOf("friction", slowDevices));
  if (!slow.length) rows.push(setting("Friction Mode", "Off", small("Turn on", () => edit("friction", null, { name: safeName(address), devices: [address] }), `Turn on Friction Mode for ${name}`), { note: slowNote || "Interrupts it, or some of its apps, again and again" }));
  for (const f of slow) {
    const through = refsFor(slowDevices(f), address).filter((ref) => !isOneDevice(ref));
    rows.push(setting("Friction Mode", `On: ${slowText(f)}`, [small("Change", () => editNamed("friction", f.name), `Change Friction Mode ${f.name}`),
      through.length ? small(group(through[0]) ? `Take out of ${through[0]}` : "Open", () => group(through[0]) ? drop("address_groups", through[0], address) : goTo("Templates", `friction:${f.name}`), `Friction Mode ${f.name}: leave ${through[0]}`, "danger") : small("Turn off", () => drop("friction", f.name, address), `Turn off Friction Mode ${f.name} for ${name}`, "danger")],
    { on: true, note: slowNote || (through.length ? `Set for ${shownDevices(through)}` : slowDevices(f).length > 1 ? `Also set for ${slowDevices(f).length - 1} more` : "") }));
  }

  const limits = [...limitsFor(address), ...draft.limits.filter((l) => (l.networks || []).includes(d.interface) && !refsFor(l.devices || [], address).length)], limitNote = notYet("limits", mineOf("limits", (l) => l.devices || []));
  const picked = templateFor(address);
  if (!limits.some((l) => own(l.devices || [], address).length)) rows.push(setting("Speed limit", limits.length ? "None of its own" : "None", small("Set a limit", () => edit("limits", null, { name: safeName(address), devices: [address] }), `Set a speed limit for ${name}`), { note: limitNote }));
  for (const l of limits) {
    const mine = own(l.devices || [], address).length, through = refsFor(l.devices || [], address)[0];
    rows.push(setting("Speed limit", speeds(l), [small("Change", () => editNamed("limits", l.name), `Change the speed limit ${l.name}`), mine > 0 && small("Remove", () => drop("limits", l.name, address), `Remove the speed limit ${l.name} from ${name}`, "danger")],
      { on: true, note: limitNote || (mine ? "" : `From ${through ? shownDevice(through) : networkName(d.interface)}`) }));
  }

  rows.push(setting("Network template", picked ? picked.template.name : "None", [small(picked && !picked.through ? "Change" : "Choose", () => chooseTemplate(address), `Choose the template of ${name}`), picked && !picked.through && small("Remove", () => drop("network_templates", picked.template.name, address), `Remove the template from ${name}`, "danger")],
    { on: Boolean(picked), note: notYet("network_templates", (list) => list.filter((t) => own(t.devices || [], address).length).map((t) => t.name)) || (picked ? [picked.through && `From ${picked.through === d.interface ? networkName(picked.through) : shownDevice(picked.through)}`, templateText(picked.template)].filter(Boolean).join(". ") : "Sites, apps, VPNs and speed in one go") }));

  const skipped = own(dnsFilter().skip, address), byGroup = refsFor(dnsFilter().skip, address).filter((ref) => !isOneDevice(ref)), filtered = dnsFilter().networks.includes(d.interface);
  const decides = picked && hasNames(picked.template);
  rows.push(setting("Ad blocking", decides ? "The template decides" : skipped.length || byGroup.length ? "Off for this device" : filtered ? "On" : "Off in this network",
    decides ? null : skipped.length ? small("Turn on again", () => setFilter({ skip: dnsFilter().skip.filter((ref) => !own([ref], address).length) }), `Turn ad blocking on again for ${name}`) : byGroup.length ? small("Open", () => goTo("Ad blocking", "Devices without the filter"), `${name}: open the devices without the filter`)
      : filtered ? small("Turn off", () => setFilter({ skip: [...dnsFilter().skip, address] }), `Turn ad blocking off for ${name}`) : small("Open", () => go("Ad blocking"), "Open Ad blocking"),
    { note: byGroup.length ? `Through ${shownDevices(byGroup)}` : notYet("dns_filter", (f) => own((f || {}).skip || [], address)) }));
  for (const e of exceptions().filter((one) => one.devices && refsFor(one.devices, address).length)) {
    const mine = own(e.devices, address);
    rows.push(setting("Allowed site", e.site, mine.length ? small("Block again", () => blockAgain(e, own(e.devices, address)), `Block ${e.site} again for ${name}`, "danger") : small("Open", () => goTo("Ad blocking", "Allowed sites"), `Open the allowed site ${e.site}`), { on: true, note: mine.length ? "" : `Through ${shownDevices(refsFor(e.devices, address))}` }));
  }

  const groups = draft.address_groups.filter((g) => covers(g.name, address));
  rows.push(h("div", { className: "setting", "data-at": "setting:Groups" }, h("div", {}, h("strong", {}, "Groups"), groups.length ? h("span", { className: "chips" }, groups.map((g) => h("span", { className: "chip" }, g.name, own(g.members, address).length > 0 && h("button", { type: "button", ariaLabel: `Take ${name} out of the group ${g.name}`, onclick: () => drop("address_groups", g.name, address) }, "×"))))
    : h("span", { className: "state" }, "None"), notYet("address_groups", (list) => list.filter((g) => own(g.members, address).length).map((g) => g.name)) && h("small", {}, "Not applied yet")), h("div", { className: "tools" }, small("Add", () => addToGroup(address), `Add ${name} to a group`))));

  const rules = draft.rules.filter((r) => refsFor([...(r.source || []), ...(r.destination || [])], address).length);
  if (rules.length) rows.push(setting("Rules that name it", rules.map((r) => r.name).join(", "), small("Open", () => goTo("Rules", `rules:${rules[0].name}`), "Open the rules")));
  return rows.filter(Boolean);
}

function describeDevice(d) {
  const info = infoOf(d.address, plainMac(d.mac) || undefined), guess = kindName(deviceKind(d));
  dialog("Name and picture", (close) => form([
    field("Name", input("name", { value: info ? info.name : nameOf(d.address) === d.address ? "" : nameOf(d.address), maxLength: 40 }), "For example Living room TV"),
    h("fieldset", {}, h("legend", {}, "Picture"), h("div", { className: "kinds" }, [["", `Found by itself${info && info.kind ? "" : `: ${guess}`}`, info && info.kind ? "other" : deviceKind(d)], ...Object.keys(DEVICES).filter((kind) => kind !== "apple").map((kind) => [kind, kindName(kind), kind])].map(([value, text, art]) =>
      h("label", {}, h("input", { type: "radio", name: "kind", value, checked: value === (info && info.kind || "") }), picture(art), h("span", {}, text))))),
    d.mac && h("p", { className: "hint" }, "The name stays with the device, also when its IP address changes."),
  ], "Save to draft", async (data) => {
    const before = clone(draft), name = data.get("name").trim(), kind = data.get("kind");
    if (!name && kind) throw new Error("Give it a name too.");
    draft.device_info = draft.device_info.filter((other) => !(info && other.device === info.device));
    if (name) draft.device_info.push({ name, device: plainMac(d.mac) || d.address, ...(kind && { kind }) });
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

let openedPanel = null;
function devicePanel(d, figures, data, now) {
  const fresh = openedPanel !== d.address, kind = deviceKind(d), name = nameOf(d.address), info = infoOf(d.address, plainMac(d.mac) || undefined);
  openedPanel = d.address;
  const facts = [["IP address", d.address], ["Hardware address", d.mac || "Not known"], ["Maker", d.maker || (/^.[26ae]/.test(plainMac(d.mac)) ? "Hidden by the device" : "Not known")], ["Network", networkName(d.interface) || "Not known"], ...(d.user ? [["VPN user", d.user]] : []),
    ...(figures ? [["Now", now ? `${speed(now[0])} down, ${speed(now[1])} up` : "No traffic"], ["Last 24 hours", data ? `${amount(data[0])} down, ${amount(data[1])} up` : "Nothing"]] : [])];
  return h("aside", { className: `panel${fresh ? " fresh" : ""}`, ariaLabel: name, "data-for": d.address },
    h("div", { className: "panel-head", "data-for": d.address }, picture(kind, "device-art large"), h("div", {}, h("h2", {}, name), h("p", { className: "soft" }, kindName(kind)), h("p", {}, deviceState(d))),
      h("button", { type: "button", className: "close reading", ariaLabel: "Close", onclick: () => showDevice(null) }, "×")),
    canChange() && h("div", { className: "panel-tools", "data-for": d.address }, small("Name and picture", () => describeDevice(d), `Name and picture of ${name}`),
      d.mac && !d.online && zoneOf(d.interface) !== "VPN" && small("Wake up", () => wake(d), `Wake ${name} up`),
      info && small("Reset the name", () => { draft.device_info = draft.device_info.filter((other) => other.device !== info.device); save(); }, `Reset the name of ${name}`),
      session.role === "Admin" && active().activity && small("Sites and apps", () => { activityDevice = d.address; activityRange = "day"; go("Activity"); }, `See the sites and apps of ${name}`)),
    h("dl", { "data-for": d.address }, facts.map(([title, value]) => [h("dt", {}, title), h("dd", {}, value)])),
    h("h3", {}, "Settings"), h("div", { className: "settings", "data-for": d.address }, deviceSettings(d)),
    canChange() && h("p", { className: "hint" }, "Nothing changes until you review and apply it."));
}

function showDevice(address) {
  oneDevice = address;
  if (!address) openedPanel = null;
  if (page !== "Devices") return go("Devices");
  history.pushState({ page, oneDevice, activityDevice }, "", `/#page=${encodeURIComponent(page)}`);
  render();
}

/* ---------- network templates ---------- */

const hasNames = (t) => t.access === "only" || (t.apps || []).length + (t.block || []).length + (t.lists || []).length + (t.safe || []).length > 0 || Boolean(t.vpn) && t.vpn !== "allow";
const VPNS = { allow: "Allowed", block: "Blocked", only: "Only to the servers below" };
const STARTS = [
  ["Kids", "tv", { name: "kids", lists: ["ads", "threats", "adult", "gambling"], safe: ["search", "youtube"], apps: ["TikTok", "Snapchat", "Discord"], vpn: "block" }],
  ["Guests", "phone", { name: "guests", lists: ["threats"], down: 20, up: 5 }],
  ["Homework only", "laptop", { name: "homework", access: "only", allow: ["wikipedia.org", "khanacademy.org", "google.com", "gstatic.com", "googleapis.com"], vpn: "block" }],
  ["Work", "windows-laptop", { name: "work", lists: ["ads", "threats"], apps: ["Netflix", "TikTok", "Steam"] }],
];

// What a template does, in a few words.
function templateLines(t) {
  const apps = t.apps || [], allow = t.allow || [], block = t.block || [];
  const few = (list) => list.length > 4 ? `${list.slice(0, 4).join(", ")} and ${list.length - 4} more` : list.join(", ");
  return [
    t.access === "only" ? ["Works", few([...apps, ...allow]) + ". Everything else is blocked"] : (apps.length + block.length > 0) && ["Blocked", few([...apps, ...block])],
    t.access !== "only" && allow.length > 0 && ["Always allowed", few(allow)],
    t.access === "only" && block.length > 0 && ["Blocked", few(block)],
    (t.lists || []).length > 0 && ["Lists", t.lists.map((name) => LISTS[name][0]).join(", ")],
    (t.safe || []).length > 0 && ["Safe search", t.safe.map((name) => SAFE[name][0]).join(", ")],
    t.vpn && t.vpn !== "allow" && ["Own VPN apps", t.vpn === "block" ? "Blocked" : `Only ${(t.vpn_servers || []).join(", ")}`],
    t.service && ["Goes through", `VPN service ${t.service}`],
    (t.down || t.up) && ["Speed", speeds(t) + (t.together ? "" : " for each device")],
  ].filter(Boolean);
}
const templateText = (t) => templateLines(t).map(([title, text]) => `${title}: ${text}`).join(". ") || "It has no rules yet";

function editTemplate(index = null, preset = {}) {
  const old = index === null ? null : draft.network_templates[index], t = old || preset;
  const ticks = (key, options, chosen) => h("div", { className: "choices" }, options.map(([value, text]) => h("label", { className: "check" }, h("input", { type: "checkbox", name: key, value, checked: (chosen || []).includes(value) }), text)));
  const ports = Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] !== "WAN").sort(), appsTitle = h("legend", {});
  const servers = field("Allowed VPN servers", input("vpn_servers", { value: (t.vpn_servers || []).join(", ") }), "Their addresses, separated by commas, for example the one of your company");
  const allowNote = h("span", { className: "hint" });
  const show = (only) => {
    appsTitle.textContent = only ? "Apps that work" : "Blocked apps";
    allowNote.textContent = only ? "These work too, with everything under them, separated by commas. For example wikipedia.org, khanacademy.org" : "They work even if a list or an app above blocks them. For example news.google.com";
  };
  show(t.access === "only");
  servers.hidden = t.vpn !== "only";
  const fold = (title, note, ...content) => h("section", { className: "fold" }, h("h3", {}, title), note && h("p", { className: "hint" }, note), ...content);
  dialog(old ? `Edit template ${old.name}` : "New network template", (close) => form([
    field("Name", input("name", { value: t.name || "" }), "Of your choice, for example kids or guests. Letters, digits, - and _"),
    fold("Who uses it", "A device can have one template. Its own choice counts before the one of its group, and that before the one of its network.",
      ports.length > 0 && h("fieldset", {}, h("legend", {}, "Whole networks"), ticks("networks", ports.map((name) => [name, networkName(name)]), t.networks)),
      h("div", { className: "field" }, h("span", { className: "soft" }, "Devices and groups"), devicePicker("devices", t.devices || []))),
    fold("Apps and sites", null,
      field("In general", h("select", { name: "access", onchange: (e) => show(e.target.value === "only") }, h("option", { value: "open" }, "Everything works, except what is blocked here"), h("option", { value: "only", selected: t.access === "only" }, "Only the apps and sites chosen here work"))),
      h("fieldset", {}, appsTitle, ticks("apps", BLOCKABLE.map((name) => [name, name]), t.apps)),
      h("label", { className: "field" }, "Allowed sites", input("allow", { value: (t.allow || []).join(", ") }), allowNote),
      field("Blocked sites", input("block", { value: (t.block || []).join(", ") }), "For example reddit.com, 9gag.com"),
      h("fieldset", {}, h("legend", {}, "Block everything on these lists"), ticks("lists", Object.entries(LISTS).map(([name, [title]]) => [name, title]), t.lists)),
      h("fieldset", {}, h("legend", {}, "Safe search"), ticks("safe", Object.entries(SAFE).map(([name, [title]]) => [name, title]), t.safe))),
    fold("VPN", null,
      field("VPN apps on the devices", h("select", { name: "vpn", onchange: (e) => { servers.hidden = e.target.value !== "only"; } }, Object.entries(VPNS).map(([value, text]) => h("option", { value, selected: value === (t.vpn || "allow") }, text))), "This stops the well-known VPN services and protocols. A VPN that looks like a normal website can still get through"),
      servers,
      field("Send their internet traffic through", h("select", { name: "service" }, h("option", { value: "" }, "The normal internet connection"), draft.vpn_services.map((s) => h("option", { value: s.name, selected: s.name === t.service }, `VPN service ${s.name}`))),
        draft.vpn_services.length ? "If the VPN service does not answer, their internet stops, so that nothing goes around it" : "To use a VPN service such as Proton VPN or Mullvad, add it first on the page VPN")),
    fold("Speed", "Empty means no limit.",
      h("div", { className: "filters" }, field("Download, in Mbit/s", input("down", { value: t.down ?? "" })), field("Upload, in Mbit/s", input("up", { value: t.up ?? "" }))),
      h("label", { className: "check" }, h("input", { type: "checkbox", name: "together", checked: Boolean(t.together) }), "All devices with this template share this speed (otherwise each device gets it)")),
  ], "Save to draft", async (data) => {
    const names = (key) => data.get(key).split(/[\s,]+/).filter(Boolean), before = clone(draft), item = { name: data.get("name").trim() };
    const put = (key, value) => { if (Array.isArray(value) ? value.length : value) item[key] = value; };
    for (const key of ["networks", "apps", "lists", "safe"]) put(key, data.getAll(key));
    put("devices", pickedDevices(data, "devices"));
    if (data.get("access") === "only") item.access = "only";
    for (const key of ["allow", "block"]) put(key, names(key));
    if (data.get("vpn") !== "allow") item.vpn = data.get("vpn");
    if (data.get("vpn") === "only") put("vpn_servers", names("vpn_servers"));
    put("service", data.get("service"));
    for (const key of ["down", "up"]) { const value = read({ key, type: "decimal", optional: true }, data); if (value !== undefined) item[key] = value; }
    if (data.has("together")) item.together = true;
    if (old) draft.network_templates[index] = item; else draft.network_templates.push(item);
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

// Gives a device or a group a template, or takes it away. A device of its own leaves the template that it had.
async function giveTemplate(ref, name) {
  const before = clone(draft), leave = (other) => other === ref || isOneDevice(ref) && isOneDevice(other) && covers(other, IP.test(ref) ? ref : (allDevices().find((d) => d.mac === plainMac(ref)) || {}).address || ref);
  for (const t of draft.network_templates) { if (t.devices) t.devices = t.devices.filter((other) => !leave(other)); if (t.name === name) t.devices = [...(t.devices || []), ref]; }
  try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
}

function chooseTemplate(ref) {
  const list = draft.network_templates, now = isOneDevice(ref) ? list.find((t) => own(t.devices || [], ref).length) : list.find((t) => (t.devices || []).includes(ref)), mac = IP.test(ref) && macOf(ref);
  if (!list.length) return editTemplate(null, { devices: [ref] });
  dialog(`Network template of ${shownDevice(ref)}`, (close) => form([
    h("fieldset", { className: "picks" }, h("legend", { hidden: true }, "Template"), [["", "None", "Only the settings of its group or network count"], ...list.map((t) => [t.name, t.name, templateText(t)])].map(([value, title, text]) =>
      h("label", {}, h("input", { type: "radio", name: "template", value, checked: value === (now ? now.name : "") }), h("span", {}, h("strong", {}, title), h("small", {}, text))))),
    mac && h("label", { className: "check" }, h("input", { type: "checkbox", name: "mac", checked: true }), "Remember the device by its hardware address, so that it keeps the template when its IP address changes"),
    h("div", {}, button("Make a new template", () => { close(); editTemplate(null, { devices: [ref] }); }, "plain")),
  ], "Save to draft", async (data) => { await giveTemplate(mac && data.has("mac") ? mac : ref, data.get("template")); close(); save(); }, close));
}

function templateCards() {
  const list = draft.network_templates;
  const users = (t) => [...(t.networks || []).map((name) => [name, networkName(name), () => { t.networks = t.networks.filter((other) => other !== name); }]), ...(t.devices || []).map((ref) => [ref, shownDevice(ref), () => { t.devices = t.devices.filter((other) => other !== ref); }])];
  const at = (t) => draft.network_templates.findIndex((other) => other.name === t.name);
  return h("div", { className: "cards wide" }, list.map((t) => h("article", { className: "card", "data-at": `network_templates:${t.name}` },
    h("div", { className: "head" }, h("h3", {}, t.name), h("div", { className: "tools" }, small("Edit", () => editTemplate(at(t)), `Edit the template ${t.name}`), small("Delete", () => { draft.network_templates.splice(at(t), 1); save(); }, `Delete the template ${t.name}`, "danger"))),
    h("dl", { className: "lines" }, templateLines(t).map(([title, text]) => [h("dt", {}, title), h("dd", {}, text)])), !templateLines(t).length && h("p", { className: "soft" }, "It has no rules yet."),
    h("div", { className: "chips" }, users(t).map(([ref, text]) => h("span", { className: "chip" }, text, h("button", { type: "button", ariaLabel: `Take the template ${t.name} from ${text}`, onclick: () => { const now = draft.network_templates[at(t)]; for (const key of ["networks", "devices"]) if (now[key]) now[key] = now[key].filter((other) => other !== ref); save(); } }, "×")))),
    !users(t).length && h("p", { className: "notice" }, "Nothing uses it yet. Choose Edit to give it to a network, device or group."),
    !same(t, active().network_templates.find((other) => other.name === t.name)) && h("small", { className: "soft" }, "Not applied yet"))));
}

const templatePart = () => part("Network templates", "One set of rules for a network, a group or a device: which apps and sites work, which are blocked, VPN and speed. Give it to as many as you like.", button("New template", () => editTemplate(), "main"),
  draft.network_templates.length > 0 && templateCards(),
  canChange() && h("div", { className: "starts" }, h("span", { className: "soft" }, draft.network_templates.length ? "Start from an example:" : "Start with one of these, and change it as you like:"), STARTS.map(([title, art, preset]) => h("button", { type: "button", className: "start", onclick: () => editTemplate(null, preset) }, picture(art), title))),
  changingAddresses(draft.network_templates.flatMap((t) => t.devices || [])),
  h("p", { className: "hint" }, "Apps and sites are recognized by their names. A device that uses the address of a server directly gets around that, so this helps with children and guests, and is no protection against an attacker."));

/* ---------- VPN services ---------- */

function addVpnService() {
  const pasted = h("textarea", { name: "file", rows: 7, spellcheck: false, ariaLabel: "The settings as text" });
  dialog("Add a VPN service", (close) => form([
    h("p", {}, "At your VPN service, make a file for WireGuard and download it. Proton VPN has this under Downloads, WireGuard configuration. Mullvad has it under WireGuard configuration. Choose the platform Router or Linux."),
    field("Name", input("name"), "Of your choice, for example proton-us. Letters, digits, - and _"),
    field("The file", h("input", { type: "file", accept: ".conf,.txt", onchange: async (e) => { if (e.target.files[0]) pasted.value = await e.target.files[0].text(); } })),
    h("details", {}, h("summary", {}, "Paste the text instead"), pasted),
    h("p", { className: "hint" }, "The private key in the file is saved on the firewall only. It is not in backups, so keep the file."),
  ], "Add to draft", async (data) => {
    if (!pasted.value.trim()) throw new Error("Choose the file first.");
    const { service } = await call("/api/vpn/service", { config: draft, name: data.get("name").trim(), file: pasted.value });
    draft.vpn_services.push(service);
    close();
    save();
    goTo("VPN", `Next steps for ${service.name}`);
  }, close));
}

// What is still missing until a VPN service carries traffic.
function serviceSteps(s) {
  const templates = draft.network_templates.filter((t) => t.service === s.name), used = templates.some((t) => (t.networks || []).length || (t.devices || []).length), found = (vpn.services || []).find((other) => other.public_key === s.public_key);
  const open = (name) => button("Open templates", () => goTo("Templates", "Network templates"), "", { ariaLabel: `Next step for ${s.name}: ${name}` });
  return stepList(`Next steps for ${s.name}`, [
    [templates.length ? "done" : "todo", "Choose it in a network template", templates.length ? `Chosen in ${templates.map((t) => t.name).join(", ")}.` : "In a template, choose it under “Send their internet traffic through”.", !templates.length && open("choose it in a template")],
    [used ? "done" : "todo", "Give the template to devices or networks", "Only their internet traffic goes through the service. They still need a rule to WAN, as for the normal internet. The firewall does the translation (NAT) for the service itself.", templates.length > 0 && !used && open("give the template to devices")],
    applyStep(),
    [found && found.seen ? "done" : "todo", "Wait for “Connected”", "It appears in the table above a few seconds after you apply. If not, the file may be old: make a new one at the service."],
  ]);
}

function servicePart() {
  const state = (s) => {
    if (!active().vpn_services.some((other) => same(other, s))) return "Not applied yet";
    const found = (vpn.services || []).find((other) => other.public_key === s.public_key);
    return !found ? "Starting" : !found.seen ? h("span", { className: "deny" }, "No answer yet") : Date.now() / 1000 - found.seen < 200 ? [h("span", { className: "allow" }, "Connected"), h("br", {}), h("small", {}, `${amount(found.received)} down, ${amount(found.sent)} up`)] : [h("span", { className: "deny" }, "No answer"), h("br", {}), h("small", {}, `since ${new Date(found.seen * 1000).toLocaleString()}`)];
  };
  const users = (s) => draft.network_templates.filter((t) => t.service === s.name).map((t) => t.name);
  return [part("VPN services", "Send the internet traffic of chosen devices through a service such as Proton VPN or Mullvad. The sites they visit see the address of the service.", button("Add a VPN service", addVpnService, draft.vpn_services.length ? "" : "main"),
    table("vpn_services", [["Name", (s) => s.name], ["Server", (s) => `${s.server}:${s.port}`], ["Status", state], ["Used by", (s) => users(s).length ? users(s).map((name) => `template ${name}`).join(", ") : button("Choose a template", () => goTo("Templates", "Network templates"), "plain reading")]], "None yet.", false, false),
    draft.vpn_services.length > 0 && !draft.secure_dns && h("p", { className: "notice" }, "The names of the sites are still looked up through your normal connection. ", button("Turn on encrypted DNS", () => goTo("DHCP and DNS", "Where the firewall looks up names"), "plain"), "to hide them from your internet provider.")), ...draft.vpn_services.map(serviceSteps)];
}

/* ---------- terminal ---------- */

let printed = [], typed = [], typedAt = 0, adminUntil = 0;

function unlockAdmin(why, then) {
  dialog("Is it you?", (close) => form([
    h("p", {}, why), field("Password", input("password", { type: "password", autocomplete: "current-password" })), field("Phone code", input("otp", OTP), "The 6 digits from your authenticator app"),
  ], "Unlock", async (data) => {
    const { seconds } = await call("/api/terminal/unlock", { password: data.get("password"), otp: data.get("otp") });
    adminUntil = Date.now() + seconds * 1000;
    close(); then();
  }, close));
}

function terminalPage() {
  const output = h("div", { className: "screen", role: "log", ariaLabel: "Output", tabIndex: 0 }), line = input("command", { ariaLabel: "Command", placeholder: "Type a command, for example ping google.com", spellcheck: false }), state = h("span", { className: "soft" });
  const draw = () => { output.replaceChildren(...printed.map(([kind, text]) => h("pre", { className: kind }, text))); output.scrollTop = output.scrollHeight; };
  const say = (kind, text) => { printed = [...printed, [kind, text]].slice(-200); draw(); };
  const lock = button("Lock", async () => { await call("/api/terminal/unlock", { lock: true }).catch(() => {}); adminUntil = 0; tell(); }, "small");
  const tell = () => { const left = Math.max(0, Math.ceil((adminUntil - Date.now()) / 60000)); state.textContent = left ? `Admin commands are open for ${left} more ${left === 1 ? "minute" : "minutes"}.` : "Admin commands are locked."; lock.hidden = !left; };
  const unlock = (then) => unlockAdmin("This command can interrupt the network. To go on, prove again that it is you. The admin commands then stay open for 5 minutes.", () => { tell(); then(); });
  const sure = (text, warning, then) => dialog(`Run ${text}?`, (close) => form(h("p", { className: "notice" }, warning), "Run it", async () => { close(); await then(); }, close));
  const run = async (text, yes = false) => {
    line.disabled = true;
    try {
      const answer = await call("/api/terminal", { text, yes }, false, 45000);
      if (answer.needs === "admin") return unlock(() => run(text));
      if (answer.needs === "yes") return sure(text, answer.warning, () => run(text, true));
      say("answer", answer.text);
    } catch (error) { say("problem", error.message); } finally { line.disabled = false; line.focus(); }
  };
  line.addEventListener("keydown", (e) => {
    if (!["ArrowUp", "ArrowDown"].includes(e.key) || !typed.length) return;
    e.preventDefault();
    typedAt = Math.min(typed.length, Math.max(0, typedAt + (e.key === "ArrowUp" ? -1 : 1)));
    line.value = typed[typedAt] || "";
  });
  const enter = (text) => {
    text = text.trim();
    if (!text) return;
    typed = [...typed.filter((other) => other !== text), text].slice(-50);
    typedAt = typed.length;
    line.value = "";
    if (text === "clear") { printed = []; return draw(); }
    say("asked", text);
    if (text === "lock") { lock.click(); return say("answer", "The admin commands are locked."); }
    run(text);
  };
  tell(); draw();
  return [
    h("h1", {}, "Terminal"),
    h("section", { "data-own": "" },
      h("p", { className: "soft" }, "A small set of safe commands to look at the network and this firewall. It is not a full command line, so nothing here can break the machine. Commands that interrupt something need your password and phone code again, and a yes each time."),
      h("div", { className: "choices" }, ["help", "ping google.com", "trace google.com", "lookup google.com", "interfaces", "services", "log 30"].map((text) => button(text, () => enter(text), "small"))),
      h("div", { className: "console", onclick: (e) => { if (e.target.matches(".console, .screen, .prompt") && !String(getSelection())) line.focus(); } }, output, h("form", { className: "prompt", onsubmit: (e) => { e.preventDefault(); enter(line.value); } }, h("span", { ariaHidden: "true" }, ">"), line, h("button", {}, "Run"))),
      terminalColorPart(),
      session.role === "Admin" && h("div", { className: "choices" }, state, lock)),
  ];
}

/* ---------- taking back one change before it is applied ---------- */

// The list of changes names a section and an item. This puts that item back as it is in use now.
function putBack({ section, name, what }) {
  const before = clone(draft), old = active();
  if (Array.isArray(old[section]) && (old[section][0] || draft[section][0] || {}).name !== undefined) {
    if (what === "order") { const places = old[section].map((item) => item.name); draft[section].sort((a, b) => places.indexOf(a.name) - places.indexOf(b.name)); }
    else {
      const was = old[section].findIndex((item) => item.name === name), at = draft[section].findIndex((item) => item.name === name);
      if (was < 0) draft[section].splice(at, 1);
      else if (at < 0) draft[section].splice(was, 0, old[section][was]);
      else draft[section][at] = old[section][was];
    }
  } else if (name) { if (old[section][name] === undefined) delete draft[section][name]; else draft[section][name] = old[section][name]; }
  else draft[section] = old[section];
  return call("/api/preview", { config: draft }).catch((error) => { draft = before; throw new Error(`This belongs to another change, so take back that one first. ${error.message}`); });
}
