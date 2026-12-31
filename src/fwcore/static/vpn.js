"use strict";
/* The VPN: its users, their keys, the user groups that say what they reach, and what is still missing until it works. */

const keysOf = (user, config = draft) => config.vpn_devices.filter((d) => d.user === user);
const usersIn = (group, config = draft) => config.vpn_users.filter((u) => (u.groups || []).includes(group));
const reaches = (g) => Boolean((g.networks || []).length || (g.devices || []).length || g.internet);
const allowsVpn = (r) => inZone(r.src_zone, "VPN") && r.action === "allow" && r.enabled !== false;
// Rules without a source count for every VPN user, whatever the group says.
const openRules = () => draft.rules.filter((r) => allowsVpn(r) && !(r.source || []).length);
const countOf = (n, one, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;

function reachText(g) {
  const inside = [...(g.networks || []).map(networkName), ...(g.devices || []).map(shownDevice)];
  return [inside.length && `${inside.join(", ")}${(g.services || []).length ? ` (only ${g.services.join(", ")})` : ""}`, g.internet && "Internet"].filter(Boolean).join(", ") || "Nothing yet";
}

/* What is still missing until a VPN works. A step is [state, title, text, button]; the state is "done", "todo", "check" or "optional". */
const STEP_STATES = { done: "Done", todo: "To do", check: "Check this", optional: "If you need it" };
function stepList(title, steps) {
  const left = steps.filter(([state]) => state === "todo" || state === "check").length;
  const list = h("ol", { className: "steps" }, steps.map(([state, name, text, action]) => h("li", { className: state },
    h("div", {}, h("strong", {}, name), h("span", { className: `badge ${{ done: "ok", todo: "wait", check: "wait" }[state] || ""}` }, STEP_STATES[state]), h("p", { className: "soft" }, text)), action)));
  return part(title, left ? `The VPN works when these are done. ${left} ${left === 1 ? "step is" : "steps are"} left.` : null, null, left ? list : h("details", {}, h("summary", {}, "Everything is done. Show the steps"), list));
}
const applyStep = () => [isChanged() ? "todo" : "done", "Apply your changes", "Until then, everything here is only a draft.", isChanged() && button("Review and apply", review, "", { ariaLabel: "Review and apply the VPN" })];

function vpnSteps() {
  const allowed = draft.rules.filter(allowsVpn), out = allowed.some((r) => inZone(r.dst_zone, "WAN")), shares = draft.outbound_nat.some((n) => n.src_zone === "VPN");
  const share = () => { draft.outbound_nat.push({ name: uniqueName("vpn-internet", draft.outbound_nat.map((n) => n.name)), src_zone: "VPN" }); save(); };
  const addresses = live.interfaces.filter((i) => draft.interfaces[i.name] === "WAN").flatMap((i) => i.addresses).map((a) => a.split("/")[0]);
  const behind = addresses.length > 0 && addresses.every(privateNet), hidden = privateNet(draft.vpn.endpoint), connected = vpn.devices.filter((d) => d.seen);
  const groups = draft.vpn_groups.filter(reaches), open = openRules(), ready = groups.filter((g) => usersIn(g.name).length);
  return stepList("Next steps", [
    (behind || hidden) && [connected.some((d) => d.from && !privateNet(d.from)) ? "done" : "check", "Let devices outside your home find the firewall",
      [behind && `Another router is between this firewall and the internet. On that router, forward ${ikeOn() ? `the UDP ports ${draft.vpn.port}, 500 and 4500` : `UDP port ${draft.vpn.port}`} to ${addresses[0]}.`,
        hidden && `The VPN now uses ${draft.vpn.endpoint}, which works only inside your home. Change it to the public address of your internet connection or a dynamic DNS name, before you add users.`, "Only testing at home? Skip this step."].filter(Boolean).join(" "),
      hidden && button("Change the address", editVpn, "", { ariaLabel: "Next step: change the address" })],
    [groups.length || allowed.length ? "done" : "todo", "Make a user group", groups.length ? `${groups.map((g) => g.name).join(", ")}.` : allowed.length ? `Your ${allowed.length === 1 ? "rule" : "rules"} ${allowed.map((r) => r.name).join(", ")} already let VPN users in.` : "It says what its users reach, for example your LAN and the internet.",
      !groups.length && button("Add a user group", () => edit("vpn_groups"), "", { ariaLabel: "Next step: add a user group" })],
    [draft.vpn_devices.length ? "done" : "todo", "Add a user", "Everyone who connects gets a key of their own: a code to scan, or a file.", !draft.vpn_devices.length && button("Add a user", addVpnUser, "", { ariaLabel: "Next step: add a user" })],
    draft.vpn_users.length > 0 && groups.length > 0 && !ready.length && !open.length && ["todo", "Put users in a user group", "No user is in a user group that reaches something, so they connect but reach nothing."],
    draft.vpn_groups.length > 0 && open.length > 0 && ["check", "Let the user groups decide", `${open.length === 1 ? "The rule" : "The rules"} ${open.map((r) => r.name).join(", ")} ${open.length === 1 ? "lets" : "let"} every VPN user in, whatever their group says. Delete ${open.length === 1 ? "it" : "them"} if only the groups should count.`,
      button(open.length === 1 ? "Delete the rule" : "Delete the rules", () => { draft.rules = draft.rules.filter((r) => !open.includes(r)); save(); }, "danger", { ariaLabel: "Next step: delete the rules for every VPN user" })],
    out && !shares && ["todo", "Finish the way to the internet", "The rule to the internet is there, but the outbound translation (NAT) is missing.", button("Add it", share, "", { ariaLabel: "Next step: add the outbound translation" })],
    applyStep(),
    [connected.length ? "done" : "todo", "Connect and try it", "Switch the VPN on in the phone or laptop, away from home, for example with WiFi off. The user then shows “Connected” below. A Windows PC does not answer pings from another network unless its own firewall allows it."],
  ].filter(Boolean));
}

/* ---------- users and their keys ---------- */

const uniqueName = (name, taken) => { let n = 1, found = name; while (taken.some((other) => other.toLowerCase() === found.toLowerCase())) found = `${name.slice(0, 28)}-${n += 1}`; return found; };
const THROUGH = { "": "What the user groups allow", inside: "Only traffic to your networks", everything: "Everything, also internet traffic" };
const throughField = () => field("What goes through the VPN", h("select", { name: "through" }, Object.entries(THROUGH).map(([value, text]) => h("option", { value }, text))), "Fixed in the settings of the key. If a user gets the internet later, make a new key");
const openvpnOn = () => Boolean(vpnOn() && draft.openvpn && draft.openvpn.enabled !== false);
const ikeOn = () => Boolean(vpnOn() && draft.ike && draft.ike.enabled !== false);
const APPS = { "": "WireGuard app (fastest, for every device)", apple: "Nothing to install: iPhone, iPad or Mac", android: "strongSwan app on Android", openvpn: "OpenVPN app" };
const appField = () => (openvpnOn() || ikeOn()) && field("How the device connects", h("select", { name: "app" }, Object.entries(APPS).filter(([app]) => !app || (app === "openvpn" ? openvpnOn() : ikeOn())).map(([value, text]) => h("option", { value }, text))));
const appOf = (d) => d.openvpn ? "OpenVPN" : d.ike ? "Built in, or strongSwan" : "WireGuard";
const labelField = () => field("Label of the key", input("label", { value: "phone", maxLength: 20 }), "Where it is used, for example phone or work-laptop. A key works on one device at a time");

// Makes a key for a user and puts it in the draft. The answer holds the settings, which are shown once.
async function makeKey(user, data) {
  const text = (key) => (data.get(key) || "").trim(), groups = (draft.vpn_users.find((u) => u.name === user).groups || []);
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(text("label"))) throw new Error("Label of the key: use letters, digits, - and _.");
  const internet = draft.vpn_groups.some((g) => g.internet && groups.includes(g.name)) || draft.rules.some((r) => allowsVpn(r) && inZone(r.dst_zone, "WAN") && (!(r.source || []).length || [user, ...groups].some((name) => r.source.includes(name))));
  const name = uniqueName(`${user}-${text("label")}`.slice(0, 32), draft.vpn_devices.map((d) => d.name));
  const made = await call("/api/vpn/device", { config: draft, name, user, ...(text("app") ? { app: text("app") } : {}), address: text("address") || freeVpnAddress({ openvpn: draft.openvpn, apple: draft.ike, android: draft.ike }[text("app")]?.address), public_key: text("public_key"), everything: text("through") ? text("through") === "everything" : internet });
  draft.vpn_devices.push(made.device);
  return made;
}

function addVpnUser() {
  const box = (name, checked) => h("label", { className: "check" }, h("input", { type: "checkbox", name: "groups", value: name, checked }), name);
  const none = h("span", { className: "hint", hidden: draft.vpn_groups.length > 0 }, "None yet. Without one, the user connects but reaches nothing.");
  const boxes = h("div", { className: "choices" }, draft.vpn_groups.map((g) => box(g.name, draft.vpn_groups.length === 1)), none);
  const newGroup = button("New user group", () => edit("vpn_groups", null, {}, (group) => { none.hidden = true; boxes.append(box(group.name, true)); }), "plain");
  dialog("Add a VPN user", (close) => form([
    field("Name", input("name"), "Who it is, for example anna. Letters, digits, - and _"),
    h("div", { className: "field" }, h("div", { className: "head" }, h("span", { className: "soft" }, "User groups"), newGroup), boxes),
    labelField(), appField(), throughField(),
  ], "Add and make the key", async (data) => {
    const before = clone(draft), name = data.get("name").trim();
    if (!name) throw new Error("Enter a name.");
    if (draft.vpn_users.some((u) => u.name.toLowerCase() === name.toLowerCase())) throw new Error(`There is a user ${name} already. Use “Add key” in the list to give the same person another key.`);
    let made;
    draft.vpn_users.push({ name, groups: data.getAll("groups"), enabled: true });
    try { made = await makeKey(name, data); } catch (error) { draft = before; throw error; }
    close();
    save();
    showVpnFile(made);
  }, close));
}

function addKey(user) {
  dialog(`Add a key for ${user}`, (close) => form([
    labelField(), appField(), throughField(),
    h("details", {}, h("summary", {}, "More"), h("div", { className: "stack more" },
      field("Address inside the VPN", input("address", { placeholder: freeVpnAddress() }), "Leave empty, and the firewall chooses a free one"),
      field("Its public key, if the device has made one", input("public_key"), "Only for WireGuard. Leave empty, and the firewall makes the key"))),
  ], "Make the key", async (data) => {
    const made = await makeKey(user, data);
    close();
    save();
    showVpnFile(made);
  }, close));
}

function showVpnFile({ device, file, qr, app, password }) {
  if (device.ike) {
    const apple = app === "apple";
    dialog(`Key ${device.name}`, (close) => h("div", { className: "stack" },
      h("p", {}, "This key is only for ", h("strong", {}, device.user || device.name), apple ? ". Download the file and bring it to the device, for example with AirDrop." : ". Install the free strongSwan app on the phone, bring this file to it and open it."),
      apple ? h("p", {}, "On an iPhone or iPad, open the file and then Settings, Profile Downloaded, Install. On a Mac, open it and then System Settings, General, Device Management. The VPN is then in the settings under VPN.")
        : h("p", {}, "The app asks for the password of the certificate: ", h("code", {}, password)),
      h("p", { className: "notice" }, `It is shown only now, and it works like a password: whoever has it gets in. If it is lost, delete the key and make a new one. It works after you apply the change.${apple ? " The device says that the profile is not signed. That is normal for a file you made yourself." : ""}`),
      h("div", { className: "actions" }, button("Download file", () => saveFile(new Blob([file], { type: "application/octet-stream" }), `${device.name}.${apple ? "mobileconfig" : "sswan"}`)), button("Done", close, "main"))));
    return;
  }
  if (device.openvpn) {
    dialog(`Key ${device.name}`, (close) => h("div", { className: "stack" },
      h("p", {}, "This key is only for ", h("strong", {}, device.user || device.name), ". Download the file, bring it to the device, and import it into the OpenVPN Connect app."),
      h("p", { className: "notice" }, "It is shown only now, and it works like a password: whoever has it gets in. If it is lost, delete the key and make a new one. It works after you apply the change."),
      h("details", {}, h("summary", {}, "Show the file"), h("pre", {}, file)),
      h("div", { className: "actions" }, button("Download file", () => saveFile(new Blob([file], { type: "text/plain" }), `${device.name}.ovpn`)), button("Done", close, "main"))));
    return;
  }
  dialog(`Key ${device.name}`, (close) => h("div", { className: "stack" },
    h("p", {}, "This key is only for ", h("strong", {}, device.user || device.name), qr ? ". In the WireGuard app on a phone, add a tunnel and scan the code. On a computer, download the file and import it into the WireGuard app."
      : ". Copy this into the WireGuard app on the device. The app already has the private key."),
    qr && h("img", { src: qr, alt: `QR code for the WireGuard app, key ${device.name}`, className: "qr" }),
    h("p", { className: "notice" }, qr ? "It is shown only now, and it works like a password: whoever has it gets in. If it is lost, delete the key and make a new one. It works after you apply the change."
      : "It works after you apply the change."),
    h("details", { open: !qr }, h("summary", {}, "Show the file"), h("pre", {}, file)),
    h("div", { className: "actions" }, button("Download file", () => saveFile(new Blob([file], { type: "text/plain" }), `${device.name}.conf`)), button("Done", close, "main")),
  ));
}

function userStatus(u) {
  const keys = keysOf(u.name), online = keys.filter(isConnected);
  if (u.enabled === false) return "Turned off";
  if (!keys.length) return "No key";
  if (online.length) return h("span", { className: "allow" }, "Connected");
  const seen = Math.max(0, ...keys.map((k) => (vpn.devices.find((d) => d.public_key === k.public_key) || {}).seen || 0));
  return seen ? new Date(seen * 1000).toLocaleString() : keys.some((k) => vpn.devices.some((d) => d.public_key === k.public_key)) ? "Never" : "Not applied yet";
}

function userParts() {
  const turn = (u) => { const user = draft.vpn_users.find((other) => other.name === u.name); user.enabled = user.enabled === false; save(); };
  const at = (u) => draft.vpn_users.findIndex((other) => other.name === u.name), lone = draft.vpn_devices.filter((d) => !d.user).length;
  const rules = draft.rules.filter((r) => inZone(r.src_zone, "VPN") && r.enabled !== false);
  return [
    part("Users", "The people who may connect. Turning a user off stops all their keys at once when you apply.", vpnOn() && button("Add user", addVpnUser, "main"),
      !draft.vpn_users.length ? h("p", { className: "soft" }, "No users yet.") : h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Name", "User groups", "Keys", "Last connected", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, draft.vpn_users.map((u) => h("tr", { className: u.enabled === false ? "off" : "", "data-at": `vpn_users:${u.name}` },
          h("td", {}, u.name), h("td", {}, (u.groups || []).join(", ") || "None"), h("td", {}, keysOf(u.name).map((k) => k.name).join(", ") || "None"), h("td", {}, userStatus(u)),
          h("td", { className: "tools" }, vpnOn() && u.enabled !== false && button("Add key", () => addKey(u.name), "plain", { ariaLabel: `Add a key for ${u.name}` }), button(u.enabled === false ? "Turn on" : "Turn off", () => turn(u), "plain", { ariaLabel: `Turn ${u.name} ${u.enabled === false ? "on" : "off"}` }),
            button("Edit", () => edit("vpn_users", at(u)), "plain", { ariaLabel: `Edit the user ${u.name}` }), button("Delete", () => remove("vpn_users", at(u)), "plain danger", { ariaLabel: `Delete the user ${u.name}` })))))))),
    part("User groups", "What users reach. A user in several groups reaches what any of them allows. You can also name a user or a user group in rules, network templates and speed limits.", button("Add user group", () => edit("vpn_groups")),
      table("vpn_groups", [["Name", (g) => g.name], ["May reach", reachText], ["Users", (g) => usersIn(g.name).map((u) => u.name).join(", ") || "None"]], "No user groups yet."),
      rules.length > 0 && h("p", { className: "soft" }, "These rules count first: ", rules.map((r, n) => [n > 0 && ", ", button(r.name, () => goTo("Rules", `rules:${r.name}`), "plain reading"), ` (${ACTIONS[r.action].toLowerCase()}, to ${zoneName(r.dst_zone)})`]), ".")),
    part("Keys", lone ? `${lone === 1 ? "1 key belongs" : `${lone} keys belong`} to no user, so no user group counts for ${lone === 1 ? "it" : "them"}. Choose Edit to pick the user.` : "Every key is one connection, labelled with who uses it. Delete a key to stop it.", null,
      table("vpn_devices", [["Key", (d) => d.name], ["User", (d) => d.user || h("span", { className: "soft" }, "No user")], ["App", (d) => appOf(d)], ["Address", (d) => d.address], ["Last connected", lastSeen], ["Data", vpnData]], "No keys yet. Add a user to make one.")),
  ];
}

/* ---------- OpenVPN ---------- */

function editOpenvpn() {
  const old = draft.openvpn || {};
  dialog("OpenVPN settings", (close) => form([
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "enabled", checked: old.enabled !== false }), "OpenVPN is on"),
    field("Protocol", h("select", { name: "protocol" }, [["udp", "UDP (faster)"], ["tcp", "TCP (for networks that block UDP)"]].map(([value, text]) => h("option", { value, selected: old.protocol === value }, text)))),
    field("Port", input("port", { value: old.port || 1194 }), "1194 is usual. TCP 443 gets through most hotel and office networks. If another router is in front of the firewall, forward this port there"),
    field("Address of the firewall inside OpenVPN", input("address", { value: old.address || "10.9.0.1/24" }), "A network that you use nowhere else"),
    draft.vpn_devices.some((d) => d.openvpn) && h("p", { className: "notice" }, "If you change the port, the protocol or the address, the devices need new files."),
  ], "Save to draft", async (data) => {
    const before = clone(draft);
    draft.openvpn = { enabled: data.has("enabled"), address: data.get("address").trim(), port: numberOr(data.get("port")), protocol: data.get("protocol") };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}
const removeOpenvpn = () => askRemoval("Delete OpenVPN?", "Delete", (notes) => {
  const keys = draft.vpn_devices.filter((d) => d.openvpn);
  if (keys.length) notes.push(`${countOf(keys.length, "key")} can no longer connect: ${keys.map((d) => d.name).join(", ")}.`);
  draft.openvpn = null;
  draft.vpn_devices = draft.vpn_devices.filter((d) => !d.openvpn);
});

function openvpnPart() {
  const o = draft.openvpn, keys = draft.vpn_devices.filter((d) => d.openvpn).length;
  return part("OpenVPN", "For devices that cannot use WireGuard, and for places that block it. The users, the user groups and what they reach are the same.",
    h("div", { className: "both" }, o && button("Delete", removeOpenvpn, "danger", { ariaLabel: "Delete OpenVPN" }), button(o ? "Change" : "Set up", editOpenvpn, "", { ariaLabel: o ? "Change OpenVPN" : "Set up OpenVPN" })),
    h("p", {}, !o ? (active().openvpn ? "You deleted OpenVPN in your draft. It keeps running until you apply." : "OpenVPN is not set up.") : o.enabled === false ? "OpenVPN is off. Its keys are kept."
      : !vpnOn() ? "OpenVPN is off, because the VPN above is off." : `On at ${draft.vpn.endpoint}, ${(o.protocol || "udp").toUpperCase()} port ${o.port || 1194}. ${keys ? `${countOf(keys, "key uses", "keys use")} it.` : "Choose OpenVPN when you add a key."}`,
      o && !same(o, active().openvpn) && [h("br", {}), h("small", {}, "not applied yet")]));
}

/* ---------- the VPN that is built into devices (IKEv2) ---------- */

function editIke() {
  const old = draft.ike || {};
  dialog("VPN built into iPhone, iPad and Mac", (close) => form([
    h("label", { className: "check" }, h("input", { type: "checkbox", name: "enabled", checked: old.enabled !== false }), "It is on"),
    field("Address of the firewall inside this VPN", input("address", { value: old.address || "10.11.0.1/24" }), "A network that you use nowhere else"),
    h("p", { className: "notice" }, draft.vpn_devices.some((d) => d.ike) ? "If you change the address, the devices need new files." : "It uses the UDP ports 500 and 4500. If another router is in front of the firewall, forward both there."),
  ], "Save to draft", async (data) => {
    const before = clone(draft);
    draft.ike = { enabled: data.has("enabled"), address: data.get("address").trim() };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}
const removeIke = () => askRemoval("Delete the VPN that is built into iPhone, iPad and Mac?", "Delete", (notes) => {
  const keys = draft.vpn_devices.filter((d) => d.ike);
  if (keys.length) notes.push(`${countOf(keys.length, "key")} can no longer connect: ${keys.map((d) => d.name).join(", ")}.`);
  draft.ike = null;
  draft.vpn_devices = draft.vpn_devices.filter((d) => !d.ike);
});

function ikePart() {
  const o = draft.ike, keys = draft.vpn_devices.filter((d) => d.ike).length;
  return part("Built into iPhone, iPad and Mac", "These devices connect without an app (IKEv2). Android phones use the free strongSwan app. The users, the user groups and what they reach are the same. On Windows, use WireGuard.",
    h("div", { className: "both" }, o && button("Delete", removeIke, "danger", { ariaLabel: "Delete the VPN built into iPhone, iPad and Mac" }), button(o ? "Change" : "Set up", editIke, "", { ariaLabel: `${o ? "Change" : "Set up"} the VPN built into iPhone, iPad and Mac` })),
    h("p", {}, !o ? (active().ike ? "You deleted it in your draft. It keeps running until you apply." : "It is not set up.") : o.enabled === false ? "It is off. Its keys are kept."
      : !vpnOn() ? "It is off, because the VPN above is off." : `On at ${draft.vpn.endpoint}, UDP ports 500 and 4500. ${keys ? `${countOf(keys, "key uses", "keys use")} it.` : "Choose it when you add a key."}`,
      o && !same(o, active().ike) && [h("br", {}), h("small", {}, "not applied yet")]));
}

/* ---------- other sites ---------- */

const SITE_START = { both: "Both sides", here: "Only we", there: "Only they" };

// Without a key of the other side, the firewall makes one. Its file is shown once, after the site is in the draft.
async function makeSite(item, old) {
  if (item.endpoint && !/:[0-9]+$/.test(item.endpoint)) item.endpoint += ":51820";
  if (old && old.address) item.address = old.address;
  if (item.public_key) return null;
  item.address = item.address || freeVpnAddress();
  const { site, file } = await call("/api/vpn/site", { config: { ...draft, vpn_sites: draft.vpn_sites.filter((s) => s !== old) }, site: item });
  item.public_key = site.public_key;
  return () => showSite(item.name, file, true);
}

function showSite(name, file, made) {
  dialog(`Settings for the router in ${name}`, (close) => h("div", { className: "stack" },
    h("p", {}, made ? "Import this file into the router or firewall there, if it knows WireGuard. pfSense, OPNsense, UniFi, MikroTik and Linux do." : "Enter this into the router or firewall there. It keeps its own private key."),
    made && h("p", { className: "notice" }, "The file is shown only now, and it works like a password. If it is lost, empty the public key of the site and save, and a new one is made."),
    h("pre", {}, file),
    h("div", { className: "actions" }, button("Download file", () => saveFile(new Blob([file], { type: "text/plain" }), `${name}.conf`)), button("Done", close, "main"))));
}
const openSite = async (s) => { try { showSite(s.name, (await call("/api/vpn/site", { config: draft, site: s })).file, false); } catch (error) { toast(error.message); } };

function siteStatus(s) {
  if (s.enabled === false) return "Off";
  const found = vpn.devices.find((d) => d.public_key === s.public_key);
  if (!found || !(active().vpn_sites || []).some((other) => same(other, s))) return "Not applied yet";
  return found.online ? [h("span", { className: "allow" }, "Connected"), h("br", {}), h("small", {}, `${amount(found.received)} in, ${amount(found.sent)} out`)] : h("span", { className: "deny" }, found.seen ? `No answer since ${new Date(found.seen * 1000).toLocaleString()}` : "No answer yet");
}

function sitePart() {
  return part("Other sites", "Connects whole networks with each other, for example your home and an office. The devices need no app. The router or firewall of the other side must know WireGuard.", vpnOn() && button("Add site", () => edit("vpn_sites", null, { ours: Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === "LAN") })),
    table("vpn_sites", [["Name", (s) => s.name], ["Networks there", (s) => s.networks.join(", ")], ["Our networks", (s) => (s.ours || []).map(networkName).join(", ") || "None"], ["May start connections", (s) => SITE_START[s.start || "both"]], ["Status", siteStatus],
      ["Other side", (s) => vpnOn() && button("Settings", () => openSite(s), "plain", { ariaLabel: `Settings for the router in ${s.name}` })]], "No other sites."),
    vpnOn() && h("p", { className: "soft" }, "The public key of this firewall is ", h("code", {}, vpn.public_key || "made when you apply the VPN"), ". Another firewall like this one asks for it."));
}

/* How the VPN in use is doing: [colour, short text, explanation]. Red: it cannot work like this. Yellow: something is still open. */
const isConnected = (device) => { const found = vpn.devices.find((d) => d.public_key === device.public_key); return Boolean(found && found.online); };
const vpnConnected = () => (active().vpn_devices || []).filter(isConnected);
function vpnState() {
  const used = active(), on = used.vpn && used.vpn.enabled !== false, online = vpnConnected().length;
  if (!used.vpn) return draft.vpn ? ["wait", "Not applied yet", "The VPN is only in your draft. Do the next steps below."] : null;
  if (!on) return ["", "Off", "Nobody can connect."];
  const missing = [!used.vpn_devices.length && "a user with a key", !used.rules.some(allowsVpn) && !used.vpn_groups.some((g) => reaches(g) && usersIn(g.name, used).some((u) => keysOf(u.name, used).length)) && "a user group that lets them in"].filter(Boolean);
  const sites = used.vpn_sites.filter((s) => s.enabled !== false), there = sites.filter(isConnected).length;
  if (sites.length && !used.vpn_users.length) return there === sites.length ? ["ok", "Live", `${countOf(there, "site")} connected`] : ["wait", there ? "Partly connected" : "Not connected", `${countOf(sites.length - there, "site does", "sites do")} not answer.`];
  if (missing.length) return ["stop", "Not working yet", `The VPN is on, but ${missing.join(" and ")} ${missing.length > 1 ? "are" : "is"} missing.`];
  if (online) return ["ok", "Live", `${countOf(new Set(vpnConnected().map((d) => d.user || d.name)).size, "user")} connected`];
  if (movedTo(used)) return ["stop", "Not reachable", "The internet address of the firewall has changed."];
  if (privateNet(used.vpn.endpoint)) return ["wait", "Only reachable nearby", "Devices on the internet cannot find it yet. See the next steps."];
  return ["ok", "Ready", "Set up and on. Nobody is connected now."];
}
function vpnTitle() {
  const state = vpnState(), online = vpnConnected();
  if (!state) return h("h1", {}, "VPN");
  const [tone, text, more] = state;
  return h("div", { className: "titled" }, h("h1", {}, "VPN"), h("span", { className: `badge ${tone}` }, tone === "ok" ? "\u2713 " : tone ? "! " : "", text), h("small", { className: tone === "stop" ? "deny" : "soft" }, more),
    online.length > 0 && h("small", { className: "links" }, online.map((d) => h("button", { type: "button", className: "plain reading", ariaLabel: `Open ${d.name}`, onclick: () => showDevice(d.address) }, d.name))));
}
// The mark next to VPN in the menu, also for the VPN services in use.
function vpnMark() {
  const own = vpnState(), broken = active().vpn_services.filter((s) => { const found = (vpn.services || []).find((other) => other.public_key === s.public_key); return found && !(found.seen && Date.now() / 1000 - found.seen < 200); });
  const [tone, text] = broken.length && !(own && own[0] === "stop") ? ["stop", `No answer from ${broken.map((s) => s.name).join(", ")}`] : own ? [own[0], own[1] === "Live" ? own[2] : own[1]] : active().vpn_services.length ? ["ok", "Connected"] : [];
  return text && h("i", { className: `mark ${tone}`, role: "img", ariaLabel: text, title: text });
}

/* ---------- sites with IPsec ---------- */

async function makeIpsec(item, old) {
  item.version = Number(item.version);
  for (const key of ["our_id", "their_id"]) if (!item[key]) delete item[key];
  if (item.secret) return null;
  const text = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(24)))).replace(/[+/]/g, "x");
  item.secret = (await call("/api/secret", { value: text })).secret;
  return () => dialog(`Shared key for ${item.name}`, (close) => h("div", { className: "stack" }, h("p", {}, "Enter this key into the firewall of the other side. It is shown only now, and it works like a password."), h("pre", {}, text), h("div", { className: "actions" }, button("Done", close, "main"))));
}
const addIpsec = () => edit("ipsec_sites", null, { ours: Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === "LAN"), version: 2 });

function ipsecStatus(s) {
  if (s.enabled === false) return "Off";
  if (!active().ipsec_sites.some((other) => same(other, s))) return "Not applied yet";
  const found = (vpn.ipsec || {})[s.name];
  if (!found) return "Starting";
  if (found.connected) return [h("span", { className: "allow" }, "Connected"), h("br", {}), h("small", {}, `${amount(found.received)} in, ${amount(found.sent)} out`)];
  return h("span", { className: "deny" }, found.problem || (s.endpoint ? "Connecting" : "Waiting for the other side"));
}

const ipsecPart = () => part("Firewalls of other brands (IPsec)", "Connects your networks with those behind a router or firewall that does not know WireGuard, such as Fortinet, Cisco, SonicWall, Sophos, or a gateway of Azure or AWS.", button("Add site", addIpsec, "", { ariaLabel: "Add a site with IPsec" }),
  table("ipsec_sites", [["Name", (s) => s.name], ["Other side", (s) => s.endpoint || "Calls us"], ["Networks there", (s) => s.networks.join(", ")], ["Our networks", (s) => (s.ours || []).map(networkName).join(", ")], ["May start connections", (s) => SITE_START[s.start || "both"]], ["Status", ipsecStatus]], "No sites with IPsec."),
  draft.ipsec_sites.length > 0 && h("p", { className: "soft" }, "Settings that fit on the other side: IKEv2 with a pre-shared key, AES-256, SHA-256 and DH group 14 or 19, in both phases. PFS on. The networks are the same as here, mirrored."));

/* ---------- sites with OpenVPN ---------- */

let siteFile = {};  // what the firewall kept of the file, until the rest of the site is filled in

function addOpenvpnSite() {
  const pasted = h("textarea", { name: "file", rows: 7, spellcheck: false, ariaLabel: "The file as text" });
  dialog("Add a site with OpenVPN", (close) => form([
    h("p", {}, "The other firewall is the OpenVPN server. Make a client for this firewall there, and export its file with everything inside (.ovpn, inline)."),
    field("The file", h("input", { type: "file", accept: ".ovpn,.conf,.txt", onchange: async (e) => { if (e.target.files[0]) pasted.value = await e.target.files[0].text(); } })),
    h("details", {}, h("summary", {}, "Paste the text instead"), pasted),
    field("User name", input("user", { autocomplete: "off" }), "Only if the other side asks for one"),
    field("Password", input("password", { type: "password", autocomplete: "new-password" })),
    h("p", { className: "hint" }, "The keys in the file are saved on the firewall only. They are not in backups, so keep the file."),
  ], "Next", async (data) => {
    if (!pasted.value.trim()) throw new Error("Choose the file first.");
    siteFile = await call("/api/vpn/openvpn-site", { file: pasted.value, user: data.get("user").trim(), password: data.get("password") });
    close();
    edit("openvpn_sites", null, { ours: Object.keys(draft.interfaces).filter((name) => draft.interfaces[name] === "LAN") });
  }, close));
}

function openvpnSiteStatus(s) {
  if (s.enabled === false) return "Off";
  if (!active().openvpn_sites.some((other) => same(other, s))) return "Not applied yet";
  const found = (vpn.openvpn_sites || {})[s.name];
  if (!found) return "Starting";
  if (found.connected) return [h("span", { className: "allow" }, "Connected"), h("br", {}), h("small", {}, `${amount(found.received)} in, ${amount(found.sent)} out`)];
  return h("span", { className: "deny" }, found.problem || "Connecting");
}

const openvpnSitePart = () => part("Firewalls that only know OpenVPN", "Connects your networks with those behind an OpenVPN server. Where you can choose, take WireGuard or IPsec: both are faster.", button("Add site", addOpenvpnSite, "", { ariaLabel: "Add a site with OpenVPN" }),
  table("openvpn_sites", [["Name", (s) => s.name], ["Other side", (s) => s.server], ["Networks there", (s) => s.networks.join(", ")], ["Our networks", (s) => (s.ours || []).map(networkName).join(", ")], ["May start connections", (s) => SITE_START[s.start || "both"]], ["Status", openvpnSiteStatus]], "No sites with OpenVPN."),
  draft.openvpn_sites.length > 0 && h("p", { className: "soft" }, "The other side must know which networks are here. On pfSense, enter them under Client Specific Overrides as remote networks, and allow the traffic in its rules for OpenVPN."));
