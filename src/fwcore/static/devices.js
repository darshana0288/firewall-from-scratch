"use strict";
/* Devices: who is on the network, the lists to choose them from, and the sites that only some of them may open.
   A device is written as an IP address (also a network or a range), a hardware address, or the name of an address or a group. */

let network = [];

const IP = /^\d{1,3}(\.\d{1,3}){3}$/, MAC = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i, RANGE = /^[\d.]+\s*[-/]\s*[\d.]+$/;
const plainMac = (mac) => (mac || "").toLowerCase().replaceAll("-", ":");
const ipNumber = (ip) => ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);

// Every device that the firewall saw or knows by name, once.
function allDevices() {
  const found = new Map();
  for (const d of [...draft.reservations, ...draft.vpn_devices.map((d) => ({ ...d, online: isConnected(d) })), ...network, ...leases, ...knownDevices()]) {
    const old = found.get(d.address) || {};
    found.set(d.address, { address: d.address, mac: plainMac(old.mac || d.mac), name: old.name || d.name || "", maker: old.maker || d.maker || "", online: old.online || d.online || false, interface: old.interface || d.interface || "" });
  }
  // The firewall still remembers the old address of a device for a while after it moved to its VLAN.
  const all = [...found.values()], moved = (d) => { const placed = placedVlan(d, active()); return placed && d.interface !== placed.vlan && all.some((other) => other.mac === d.mac && other.interface === placed.vlan); };
  return all.filter((d) => !moved(d)).filter((d) => !d.interface || active().interfaces[d.interface] !== "WAN").sort((a, b) => b.online - a.online || Boolean(b.name) - Boolean(a.name) || a.name.localeCompare(b.name) || ipNumber(a.address) - ipNumber(b.address));
}
const macOf = (address) => (allDevices().find((d) => d.address === address) || {}).mac || "";

function covers(ref, address, mac = macOf(address)) {
  const group = draft.address_groups.find((g) => g.name === ref), named = draft.addresses.find((a) => a.name === ref);
  if (draft.vpn_users.some((u) => u.name === ref)) return keysOf(ref).some((key) => key.address === address);
  if (draft.vpn_groups.some((g) => g.name === ref)) return usersIn(ref).some((u) => covers(u.name, address, mac));
  if (group) return group.members.some((member) => member !== ref && covers(member, address, mac));
  if (named) return covers(named.value, address, mac);
  if (MAC.test(ref)) return Boolean(mac) && plainMac(ref) === mac;
  const [low, high] = ref.split("-").map((text) => text.trim()), [start, bits] = ref.split("/");
  if (high && IP.test(low)) return ipNumber(low) <= ipNumber(address) && ipNumber(address) <= ipNumber(high);
  if (bits && IP.test(start)) return Math.floor(ipNumber(start) / 2 ** (32 - bits)) === Math.floor(ipNumber(address) / 2 ** (32 - bits));
  return ref === address;
}
const isOneDevice = (ref) => IP.test(ref) || MAC.test(ref);

function shownDevice(ref) {
  if (draft.address_groups.some((g) => g.name === ref)) return `group ${ref}`;
  if (draft.address_lists.some((l) => l.name === ref)) return `list ${ref}`;
  if (draft.vpn_users.some((u) => u.name === ref)) return `VPN user ${ref}`;
  if (draft.vpn_groups.some((g) => g.name === ref)) return `VPN user group ${ref}`;
  const device = MAC.test(ref) ? allDevices().find((d) => d.mac === plainMac(ref)) : null, name = IP.test(ref) ? nameOf(ref) : device ? nameOf(device.address) : ref;
  return name === ref ? ref : `${name} (${ref})`;
}
const shownDevices = (refs, none = "Any") => refs && refs.length ? refs.map(shownDevice).join(", ") : none;

/* ---------- lists to choose from ---------- */

// What can be chosen. by is "ip", "mac" or "any", which offers names too.
function choices(by, { groups = true, names = true, lists: some = false } = {}) {
  const note = (d) => [nameOf(d.address) !== d.address && d.address, by === "mac" ? d.mac : "", !nameOf(d.address).startsWith(d.maker || " ") && d.maker, d.online ? "Online" : ""].filter(Boolean).join(", ");
  return [
    ...(some ? draft.address_lists.map((l) => ({ key: l.name, title: l.name, note: KNOWN_LISTS[l.url] || l.url, kind: "Address lists" })) : []),
    ...(groups ? draft.address_groups.map((g) => ({ key: g.name, title: g.name, note: `${g.members.length} ${g.members.length === 1 ? "member" : "members"}`, kind: "Groups" })) : []),
    ...(groups && by !== "mac" ? [...draft.vpn_users.map((u) => ({ key: u.name, title: u.name, note: countOf(keysOf(u.name).length, "key"), kind: "VPN users" })), ...draft.vpn_groups.map((g) => ({ key: g.name, title: g.name, note: countOf(usersIn(g.name).length, "user"), kind: "VPN user groups" }))] : []),
    ...(names ? draft.addresses.map((a) => ({ key: a.name, title: a.name, note: a.value, kind: "Saved addresses" })) : []),
    ...allDevices().filter((d) => by !== "mac" || d.mac).map((d) => ({ key: by === "mac" ? d.mac : d.address, title: nameOf(d.address), note: note(d), kind: "Devices on your network", device: d })),
  ];
}

let popups = 0, pressed = false;
document.addEventListener("pointerdown", () => { pressed = true; }, true);
for (const name of ["pointerup", "pointercancel"]) document.addEventListener(name, () => { pressed = false; }, true);
// Shows a list under a text field. list(text) gives the entries, choose(entry) uses one. With checked(entry), the list stays open.
function suggest(box, list, choose, checked = null) {
  const id = `list-${++popups}`, popup = h("ul", { id, role: "listbox", hidden: true, tabIndex: -1, "data-own": "" });
  if (checked) popup.ariaMultiSelectable = "true";
  let entries = [], at = -1;
  const close = () => { popup.hidden = true; box.setAttribute("aria-expanded", "false"); box.removeAttribute("aria-activedescendant"); at = -1; };
  const point = (next) => {
    at = next;
    [...popup.querySelectorAll("[role=option]")].forEach((node, n) => { node.classList.toggle("at", n === at); if (n === at) { box.setAttribute("aria-activedescendant", node.id); node.scrollIntoView({ block: "nearest" }); } });
  };
  const use = (entry) => { choose(entry); if (checked) { show(); box.focus(); } else close(); };
  const show = () => {
    const wanted = box.value.toLowerCase().split(/\s+/).filter(Boolean), before = at, scroll = popup.scrollTop;
    entries = list(box.value).filter((e) => e.always || wanted.every((word) => `${e.title} ${e.note} ${e.key}`.toLowerCase().includes(word))).slice(0, 200);
    popup.replaceChildren(...entries.flatMap((entry, n) => [
      (!n || entries[n - 1].kind !== entry.kind) && entry.kind && h("li", { className: "kind", role: "presentation" }, entry.kind),
      h("li", { id: `${id}-${n}`, role: "option", ariaSelected: String(Boolean(checked && checked(entry))), onclick: (e) => { e.preventDefault(); use(entry); } },
        checked && h("i", { className: "tick", ariaHidden: "true" }), entry.device && picture(deviceKind(entry.device), "device-art tiny"), h("span", {}, entry.title, entry.note && h("small", {}, entry.note))),
    ].filter(Boolean)));
    popup.hidden = !entries.length;
    box.setAttribute("aria-expanded", String(!popup.hidden));
    at = -1;
    if (checked && before >= 0 && before < entries.length) point(before);
    popup.scrollTop = scroll;
  };
  popup.onpointerdown = (e) => e.preventDefault();  // the field keeps the focus
  Object.entries({ role: "combobox", "aria-autocomplete": "list", "aria-controls": id, "aria-expanded": "false" }).forEach(([key, value]) => box.setAttribute(key, value));
  box.addEventListener("focus", show);
  box.addEventListener("click", () => { if (popup.hidden) show(); });
  box.addEventListener("input", () => { at = -1; if (box.isConnected) show(); });
  // In a dialog, closing moves what is below. So wait until the click that ends here is over, or the button would not be under it any more.
  box.addEventListener("blur", () => pressed ? document.addEventListener("pointerup", () => setTimeout(() => { if (document.activeElement !== box) close(); }), { once: true, capture: true }) : close());
  box.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (popup.hidden) show();
      if (entries.length) point((at + (e.key === "ArrowDown" ? 1 : at < 0 ? 0 : -1) + entries.length) % entries.length);
    } else if (e.key === "Enter" && !popup.hidden && at >= 0) { e.preventDefault(); use(entries[at]); }
    else if (e.key === "Escape" && !popup.hidden) { e.preventDefault(); e.stopPropagation(); close(); }
  });
  return h("div", { className: "suggest" }, box, popup);
}

// One device: typed, or from the list. In a form, an empty name and hardware address are filled in too.
function deviceBox(key, value, by = "ip", more = {}) {
  const box = input(key, { value, placeholder: "Type, or choose from the list" });
  return suggest(box, () => choices(by, more), (entry) => {
    box.value = entry.key;
    const others = box.form ? box.form.elements : {};
    if (!entry.device) return;
    for (const [name, text] of [["name", safeName(entry.device.address)], ["mac", entry.device.mac], ["address", entry.device.address]]) {
      if (others[name] && others[name] !== box && !others[name].value) others[name].value = text;
    }
  });
}

// Many devices, with check boxes. use(list) hears about changes; in a form, FormData has them under the key.
function devicePicker(key, chosen, { macs = true, ips = true, groups = true, names = true, lists: some = false, use = null, label = "Devices" } = {}) {
  let list = [...chosen], by = ips ? "ip" : "mac";
  const chips = h("div", { className: "chips" }), box = input(key, { placeholder: ips ? "Search or type an address" : "Search or type a hardware address", ariaLabel: `${label}: search` });
  const changed = () => { draw(); if (use) use(list); };
  const toggle = (ref) => { list = list.includes(ref) ? list.filter((other) => other !== ref) : [...list, ref]; changed(); };
  const draw = () => chips.replaceChildren(...list.map((ref) => h("span", { className: "chip" }, shownDevice(ref), h("input", { type: "hidden", name: key, value: ref }),
    h("button", { type: "button", ariaLabel: `Remove ${shownDevice(ref)}`, onclick: () => toggle(ref) }, "×"))));
  const typed = () => {
    const text = box.value.trim();
    return ips && (IP.test(text) || RANGE.test(text)) || macs && MAC.test(text) ? [{ key: text, title: `Add ${text}`, note: "", kind: "", always: true }] : [];
  };
  const add = (entry) => { box.value = ""; toggle(entry.key); };  // text that stays would count as one more device
  const menu = suggest(box, () => [...typed().filter((e) => !list.includes(e.key)), ...choices(by, { groups, names, lists: some })], add, (entry) => list.includes(entry.key));
  box.addEventListener("keydown", (e) => {
    const found = typed();
    if (e.key === "Enter" && !e.defaultPrevented) { e.preventDefault(); if (found.length && !list.includes(found[0].key)) add(found[0]); }
    if (e.key === "Backspace" && !box.value && list.length) toggle(list.at(-1));
  });
  // Outside a form, a typed address counts when the field is left.
  if (use) box.addEventListener("change", () => { const found = typed(); if (found.length && !list.includes(found[0].key)) add(found[0]); });
  draw();
  return h("div", { className: "picker" }, chips, menu,
    macs && ips && h("label", { className: "check", "data-own": "" }, h("input", { type: "checkbox", onchange: (e) => { by = e.target.checked ? "mac" : "ip"; box.focus(); } }), "Add devices by hardware (MAC) address"));
}
const pickedDevices = (data, key) => [...new Set(data.getAll(key).flatMap((text) => text.split(",")).map((text) => text.trim()).filter(Boolean))];

// A search field that suggests the devices.
function deviceSearch(key, placeholder) {
  const box = input("search", { type: "search", ariaLabel: "Search", value: filter[key], placeholder, oninput: (e) => { filter[key] = e.target.value; render(); } });
  return suggest(box, () => choices("ip", { groups: false, names: false }), (entry) => { box.value = entry.key; filter[key] = entry.key; render(); });
}

/* ---------- groups ---------- */

function addToGroup(address) {
  const refs = draft.address_groups.filter((g) => !covers(g.name, address)).map((g) => g.name);
  const name = field("Name of the new group", input("name"), "For example kids or cameras");
  name.hidden = refs.length > 0;
  dialog(`Add ${nameOf(address)} to a group`, (close) => form([
    refs.length > 0 && field("Group", h("select", { name: "group", onchange: (e) => { name.hidden = Boolean(e.target.value); } }, refs.map((ref) => h("option", { value: ref }, ref)), h("option", { value: "" }, "New group"))),
    name, macOf(address) && field("Remember the device by", h("select", { name: "by" }, h("option", { value: "" }, `IP address, ${address}`), h("option", { value: "mac" }, `Hardware address, ${macOf(address)}`)),
      "The hardware address stays the same when the IP address changes. It works for source devices, not as the destination of a rule"),
  ], "Add", async (data) => {
    const ref = data.get("by") ? macOf(address) : address, before = clone(draft), group = data.get("group") && draft.address_groups.find((g) => g.name === data.get("group"));
    if (group) group.members.push(ref); else draft.address_groups.push({ name: data.get("name").trim(), members: [ref] });
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

// In the table of groups: what counts for each one.
function groupSettings(g) {
  const found = [...draft.network_templates.filter((t) => (t.devices || []).includes(g.name)).map((t) => `template ${t.name}`), ...draft.friction.filter((f) => slowDevices(f).includes(g.name)).map((f) => `Friction Mode ${f.name}`),
    ...draft.limits.filter((l) => (l.devices || []).includes(g.name)).map((l) => `speed limit ${l.name}`), ...draft.isolated_devices.filter((d) => d.address === g.name).map(() => "blocked"), ...(dnsFilter().skip.includes(g.name) ? ["no ad blocking"] : [])];
  return found.length ? found.join(", ") : "Nothing";
}

/* ---------- allowed sites ---------- */

// Exceptions from the lists: { site, devices }, where devices null means every device.
const exceptions = (config = draft) => { const { allow, allow_for } = dnsFilter(config); return [...allow.map((site) => ({ site, devices: null })), ...allow_for]; };
const setExceptions = (list) => ({ allow: list.filter((e) => !e.devices).map((e) => e.site), allow_for: list.filter((e) => e.devices && e.devices.length) });
const EVERYONE = "Every device with ad blocking";

// Takes back what allows a site: for the named devices, or completely.
function blockAgain(entry, refs = null) {
  setFilter(setExceptions(exceptions().map((e) => !same(e, entry) ? e : { ...e, devices: refs ? e.devices.filter((ref) => !refs.includes(ref)) : [] })));
}

function allowSite({ site = "", devices = [], why = "", old = null } = {}) {
  const app = why.startsWith("app:") && why.slice(4), only = Boolean(old ? old.devices : devices.length);
  const who = h("div", { className: "field" }, h("span", { className: "soft" }, "Devices and groups"), devicePicker("devices", old ? old.devices || [] : devices), h("span", { className: "hint" }, "Choose one or more. Make groups on the Objects page"));
  who.hidden = !only;
  dialog(old ? `Who may open ${site}` : site ? `Allow ${site}` : "Allow a site", (close) => form([
    !site && field("Site", input("site"), "With everything under it. For example news.google.com"),
    field("Allow it for", h("select", { name: "scope", onchange: (e) => { who.hidden = !e.target.value; } }, h("option", { value: "only", selected: only }, "Only some devices"), h("option", { value: "", selected: !only }, EVERYONE))),
    who,
    app && h("p", { className: "soft" }, `This opens ${site}. ${app} uses more names, and they stay blocked, so parts of it may not work. To open all of ${app} for every device, untick it under Block apps on the Ad blocking page.`),
  ], old ? "Save to draft" : "Allow", async (data) => {
    const name = (site || data.get("site")).trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""), refs = data.get("scope") ? pickedDevices(data, "devices") : null;
    if (refs && !refs.length) throw new Error("Choose at least one device or group.");
    const before = exceptions().find((e) => e.site === name && e.devices), list = exceptions().filter((e) => e.site !== name);
    const changes = setExceptions([...list, { site: name, devices: refs && !old && before ? [...new Set([...before.devices, ...refs])] : refs }]);
    await call("/api/preview", { config: { ...draft, dns_filter: { ...dnsFilter(), ...changes } } });
    close();
    setFilter(changes);
  }, close));
}

// In a row about a blocked name: allow it, or show for whom it is allowed.
function allowCell(name, device, why) {
  const picked = templateFor(device);
  if (picked && hasNames(picked.template)) {
    const { template: t } = picked, at = () => draft.network_templates.find((other) => other.name === t.name), site = (t.allow || []).find((each) => name === each || name.endsWith(`.${each}`));
    if (site) return h("div", { className: "allowed" }, h("span", {}, `Allowed in the template ${t.name}`), !((active().network_templates.find((other) => other.name === t.name) || {}).allow || []).includes(site) && h("small", {}, "not applied yet"),
      button("Block again", () => { at().allow = at().allow.filter((each) => each !== site); save(); }, "plain", { ariaLabel: `Block ${site} again in the template ${t.name}` }));
    return button(`Allow in ${t.name}`, () => { const now = at(); now.allow = [...(now.allow || []), name]; now.block = (now.block || []).filter((each) => each !== name); save(); }, "plain", { ariaLabel: `Allow ${name} in the template ${t.name}` });
  }
  const found = exceptions().filter((e) => (name === e.site || name.endsWith(`.${e.site}`)) && (!e.devices || e.devices.some((ref) => covers(ref, device))));
  const entry = found.find((e) => !e.devices) || found[0];
  if (!entry) return button("Allow", () => allowSite({ site: name, devices: [device], why }), "plain", { ariaLabel: `Allow ${name}` });
  const refs = entry.devices && entry.devices.filter((ref) => covers(ref, device)), wide = refs && refs.filter((ref) => !isOneDevice(ref));
  const whom = !refs ? "every device" : wide.length ? wide.map(shownDevice).join(", ") : "this device";
  return h("div", { className: "allowed" }, h("span", {}, `Allowed for ${whom}`), entry.site !== name && h("small", {}, `with ${entry.site}`),
    !exceptions(active()).some((e) => same(e, entry)) && h("small", {}, "not applied yet"),
    button(whom === "this device" ? "Block again" : `Block again for ${whom}`, () => blockAgain(entry, refs), "plain", { ariaLabel: `Block ${entry.site} again for ${whom}` }));
}

function exceptionTable() {
  const now = exceptions(), before = exceptions(active()), found = (blocked && blocked.allowed) || {};
  const gone = before.filter((e) => !now.some((other) => other.site === e.site));
  return simpleTable(["Site", "Allowed for", "What else blocks it", ""], [...now, ...gone].map((e) => {
    const on = !gone.includes(e), known = e.site in found, needless = known && !found[e.site], label = needless ? "Remove" : "Block again";
    return [e.site,
      [e.devices ? shownDevices(e.devices) : EVERYONE, on && !before.some((other) => same(other, e)) && [h("br", {}), h("small", {}, "not applied yet")]],
      !known ? "" : needless ? "Nothing" : reasonLink(found[e.site], ""),
      on ? [button("Change", () => allowSite({ site: e.site, old: e }), "plain", { ariaLabel: `Change who may open ${e.site}` }), button(label, () => blockAgain(e), "plain danger", { ariaLabel: `${label}: ${e.site}` })]
        : [h("small", {}, "Ends when you apply "), button("Undo", () => setFilter(setExceptions([...exceptions(), e])), "plain", { ariaLabel: `Keep ${e.site} allowed` })]];
  }), "No exceptions. Choose Allow next to a blocked name, or add a site here.");
}

// An address that DHCP gave out can go to another device later.
function changingAddresses(refs) {
  const found = [...new Set(refs)].filter((ref) => IP.test(ref) && !draft.reservations.some((r) => r.address === ref) && leases.some((d) => d.address === ref));
  return found.length > 0 && h("p", { className: "notice" }, `${found.map(shownDevice).join(", ")}: this IP address can change. Give the device a fixed address, or choose it by its hardware address. `,
    found.slice(0, 5).map((ref) => button(`Fix ${ref}`, () => edit("reservations", null, { name: safeName(ref), mac: macOf(ref), address: ref }), "plain")));
}

/* ---------- redrawing only what changed ---------- */

// What a person sees of a node, without open lists.
function looks(node) {
  if (node.nodeType !== Node.ELEMENT_NODE) return node.data;
  if (node.dataset && "own" in node.dataset) return "";
  const live = "value" in node && ["INPUT", "SELECT"].includes(node.tagName) ? `${node.type === "checkbox" ? node.checked : node.value}|${node.disabled}` : "";
  const list = [...node.attributes].filter((a) => (a.name !== "style" || a.value) && !["open", "id", "aria-expanded", "aria-activedescendant", "aria-controls"].includes(a.name)).map((a) => `${a.name}=${a.value}`).sort();
  return `<${node.tagName} ${list.join(" ")} ${live}>${[...node.childNodes].map(looks).join("")}</>`;
}
const looksAlone = (node) => looks(node.cloneNode(false));

// Only in parts whose pieces do not refer to each other. The search field stays, so typing goes on.
const mayEnter = (node) => node.nodeType === Node.ELEMENT_NODE && node.matches("main, .frame, nav, .columns, .split, .split > aside, .settings, :has(input[type=search])") && !node.matches(".suggest") && ![...node.querySelectorAll(".error")].some((e) => e.textContent && !e.closest("section section"));

function patch(old, fresh) {
  const left = new Map();
  for (const node of old.childNodes) { const key = looks(node); left.set(key, [...(left.get(key) || []), node]); }
  const wanted = [...fresh.childNodes].map((node) => { const found = left.get(looks(node)); return found && found.length ? found.shift() : node; });
  const rest = [...left.values()].flat();
  const result = wanted.map((node) => {
    if (node.parentNode === old || !mayEnter(node)) return node;
    const partner = rest.find((other) => mayEnter(other) && looksAlone(other) === looksAlone(node));
    if (!partner) return node;
    rest.splice(rest.indexOf(partner), 1);
    patch(partner, node);
    return partner;
  });
  rest.forEach((node) => node.remove());
  result.forEach((node, n) => { if (old.childNodes[n] !== node) old.insertBefore(node, old.childNodes[n] || null); });
}
