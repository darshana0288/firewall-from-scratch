"use strict";
/* The VLAN of each device: chosen here, and put in place by the firewall itself or by a switch or access point that asks it. */

let vlanAnswers = null;  // the secrets for the switches, and what the switches asked last

const askVlans = (background) => call("/api/vlans", { addresses: draft ? draft.vlan_switches.map((s) => s.address) : [] }, background).then((found) => { vlanAnswers = found; }).catch(() => {});
const placedVlan = (d, config = draft) => d.mac ? config.device_vlans[plainMac(d.mac)] : undefined;
const vlanAt = (port, config = draft) => config.vlans.find((v) => vlanPort(v) === port);
// The real port that a network is on.
const cableOf = (port) => (vlanAt(port) || vlanAt(port, active()) || { port }).port;
const mainName = (port) => draft.interfaces[port] ? `${draft.interfaces[port]} (${port})` : port;

// Puts a device into a VLAN, or back into the network of its cable. What is set for its IP address goes along.
function placeDevice(d, port, by, notes = []) {
  const mac = plainMac(d.mac), home = port || cableOf(d.interface);
  if (port) draft.device_vlans[mac] = by === "switch" ? { vlan: port, by } : { vlan: port };
  else delete draft.device_vlans[mac];
  const network = (planned(draft, home) || {}).address;
  draft.reservations = draft.reservations.filter((r) => {
    if (plainMac(r.mac) !== mac || !network || isInside(r.address, network)) return true;
    const old = r.address, moved = moveReservation(r, home);
    notes.push(moved ? `Its fixed address is ${moved} from then on.` : `Its fixed address ${old} is deleted, because it belongs to the other network.`);
    if (moved) r.address = moved;
    return Boolean(moved);
  });
  if (d.interface === home || !IP.test(d.address)) return;
  if (destinationNames().has(d.address)) notes.push(`A rule names its address ${d.address} as the destination. Change that rule when it has its new address.`);
  else takeAway(d.address, mac, []);
}

const RECONNECT = "The device gets its new address when it connects again. Turn its network off and on, or restart it.";

function checkPlace(d, port, by) {
  if (!port || by === "switch") return;
  const vlan = vlanAt(port), now = placedVlan(d, active());
  if (d.interface && cableOf(d.interface) !== vlan.port) throw new Error(`${networkName(port)} is on the port ${vlan.port}, but this device is connected to ${cableOf(d.interface)}. Add a VLAN on ${cableOf(d.interface)}, or let your switch do it.`);
  if (vlanAt(d.interface, active()) && !now) throw new Error(`Your switch or virtual machine puts ${nameOf(d.address)} into ${networkName(d.interface)} itself. Take that number away there once. From then on you choose its VLAN here.`);
}

const byField = (value) => draft.vlan_switches.length > 0 && field("Who puts it there", h("select", { name: "by" },
  h("option", { value: "switch", selected: value !== "firewall" }, "The switch or access point, after it asked this firewall"), h("option", { value: "firewall", selected: value === "firewall" }, "This firewall itself")),
"Choose the switch if the device is connected to one from the list on the Network page. Only a switch or access point can also keep devices on one cable apart");

function chooseVlan(d) {
  const name = nameOf(d.address), now = placedVlan(d), cable = cableOf(d.interface), list = draft.vlans.filter((v) => draft.interfaces[vlanPort(v)] && draft.interfaces[vlanPort(v)] !== "WAN");
  if (!list.length) return dialog(`VLAN of ${name}`, (close) => [h("p", {}, "There is no VLAN yet. Add one first, then choose it here for this device."), h("div", { className: "actions" }, button("Cancel", close), button("Add VLAN", () => { close(); addVlan(); }, "main"))]);
  dialog(`VLAN of ${name}`, (close) => form([
    h("fieldset", { className: "picks" }, h("legend", { hidden: true }, "VLAN"), [["", "No VLAN", `The main network of its cable${draft.interfaces[cable] ? `, ${mainName(cable)}` : ""}`], ...list.map((v) => [vlanPort(v), v.name, `Number ${v.id} on ${v.port}, ${draft.interfaces[vlanPort(v)]}${planned(draft, vlanPort(v)) && planned(draft, vlanPort(v)).address ? `, ${planned(draft, vlanPort(v)).address}` : ""}`])]
      .map(([value, title, text]) => h("label", {}, h("input", { type: "radio", name: "vlan", value, checked: value === (now ? now.vlan : "") }), h("span", {}, h("strong", {}, title), h("small", {}, text))))),
    byField(now && (now.by || "firewall")),
    h("p", { className: "soft" }, `The firewall knows the device by its hardware address, ${plainMac(d.mac)}. ${RECONNECT}`),
  ].filter(Boolean), "Save to draft", async (data) => {
    const port = data.get("vlan"), by = data.get("by") || "firewall", before = clone(draft), notes = [];
    checkPlace(d, port, by);
    placeDevice(d, port, by, notes);
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
    if (notes.length) toast(notes.join(" "));
  }, close));
}

// In the panel of a device.
function vlanSetting(d) {
  const now = placedVlan(d), before = placedVlan(d, active()), name = nameOf(d.address), port = vlanAt(d.interface);
  if (!d.mac || !draft.interfaces[cableOf(d.interface)] || d.interface === VPN) return null;
  const asked = vlanAnswers && vlanAnswers.devices[plainMac(d.mac)];
  const note = !same(now, before) ? "Not applied yet"
    : now && d.interface && d.interface !== now.vlan ? now.by === "switch" && !asked ? "No switch has asked about this device yet" : "It moves when it connects again"
    : now ? now.by === "switch" ? "Your switch or access point puts it there" : "The firewall puts it there"
    : port ? "Your switch or virtual machine puts it there" : "Choose a VLAN to put it into another network";
  return setting("VLAN", now ? (vlanAt(now.vlan) || { name: now.vlan }).name : port ? port.name : "None", [small(now ? "Change" : "Choose", () => chooseVlan(d), `Choose the VLAN of ${name}`),
    now && small("Take out", () => { const notes = []; placeDevice(d, "", "", notes); save(); if (notes.length) toast(notes.join(" ")); }, `Take ${name} out of its VLAN`, "danger")], { on: Boolean(now), note });
}

/* ---------- on the page Network ---------- */

const devicesOf = (port, config = draft) => Object.entries(config.device_vlans).filter(([, item]) => item.vlan === port).map(([mac]) => mac);

function vlanDevices(v) {
  const port = vlanPort(v), before = devicesOf(port), first = before.length ? draft.device_vlans[before[0]].by || "firewall" : null;
  dialog(`Devices in the VLAN ${v.name}`, (close) => form([
    h("div", { className: "field" }, h("span", { className: "soft" }, "Devices"), devicePicker("devices", before, { groups: false, names: false }), h("span", { className: "hint" }, "Tick one or more. The firewall remembers each one by its hardware address")),
    byField(first),
    h("p", { className: "soft" }, RECONNECT),
  ].filter(Boolean), "Save to draft", async (data) => {
    const by = data.get("by") || "firewall", kept = clone(draft), notes = [], known = allDevices();
    const chosen = pickedDevices(data, "devices").map((ref) => {
      const d = known.find((one) => MAC.test(ref) ? one.mac === plainMac(ref) : one.address === ref) || (MAC.test(ref) ? { mac: plainMac(ref), address: plainMac(ref), interface: "" } : {});
      if (!d.mac) throw new Error(`The firewall does not know the hardware address of ${ref} yet. Type the hardware address instead.`);
      checkPlace(d, port, by);
      return d;
    });
    for (const mac of before) if (!chosen.some((d) => plainMac(d.mac) === mac)) placeDevice(known.find((d) => d.mac === mac) || { mac, address: mac, interface: port }, "", "", notes);
    for (const d of chosen) placeDevice(d, port, by, notes);
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = kept; throw error; }
    close();
    save();
    if (notes.length) toast(notes.join(" "));
  }, close));
}

function vlanCell(v) {
  const macs = devicesOf(vlanPort(v)), change = canChange() && draft.interfaces[vlanPort(v)] && draft.interfaces[vlanPort(v)] !== "WAN";
  return h("div", {}, macs.length > 0 && h("div", {}, macs.length > 4 ? `${macs.length} devices` : macs.map(shownDevice).join(", ")),
    change && button(macs.length ? "Change devices" : "Choose devices", () => vlanDevices(v), "plain", { ariaLabel: `Choose the devices of the VLAN ${v.name}` }), !same(macs, devicesOf(vlanPort(v), active())) && h("small", {}, " not applied yet"));
}

// The address of the firewall that a switch reaches.
const serverFor = (address) => live.interfaces.flatMap((i) => i.addresses).concat(Object.values(draft.interface_addresses).map((a) => a.address || "")).filter((own) => own && isInside(address, own)).map((own) => own.split("/")[0])[0];

function switchSetup(s) {
  const secret = (vlanAnswers && vlanAnswers.secrets[s.address]) || "", server = serverFor(s.address), copied = h("span", { className: "hint", role: "status" });
  dialog(`Set up ${s.name}`, (close) => h("div", { className: "stack" },
    h("p", {}, "Enter this on the switch or access point, or in its controller, as a RADIUS server for authentication:"),
    h("dl", {}, [["Server", server || "The address of this firewall in the network of the switch"], ["Port", "1812"], ["Shared secret", h("code", {}, secret || "Not known yet")]].map(([title, value]) => [h("dt", {}, title), h("dd", {}, value)])),
    h("p", {}, "Then turn on two things there:"),
    h("ul", { className: "effects" }, h("li", {}, "MAC authentication, for the WiFi network or the switch ports. Some makers call it MAB, MAC-based access control or RADIUS MAC authentication."), h("li", {}, "VLANs from RADIUS. In UniFi this is “RADIUS Assigned VLAN Support” in the RADIUS profile.")),
    h("p", { className: "soft" }, "The cable to the firewall must carry the VLANs as tagged. Try it with one port or one WiFi network first: if the firewall is off, a switch lets no new device in there."),
    copied,
    h("div", { className: "actions" }, secret && button("Copy the secret", async () => {
      try { await navigator.clipboard.writeText(secret); copied.textContent = "Copied."; } catch { copied.textContent = "Your browser did not allow it. Select the secret and copy it."; }
    }), button("Done", close, "main"))));
}

function switchState(s) {
  if (!active().vlan_switches.some((other) => other.address === s.address)) return "Not applied yet";
  const last = vlanAnswers && vlanAnswers.switches[s.address];
  return !last ? "Has not asked yet" : last.problem ? h("span", { className: "deny" }, `${last.problem}.`) : `Asked ${shortTime(last.time)}`;
}

function switchPart() {
  const count = Object.values(draft.device_vlans).filter((item) => item.by === "switch").length;
  return part("Switches and WiFi", "A managed switch or access point can ask this firewall for the VLAN of every device that connects (RADIUS). Then you choose the VLAN here, and the switch keeps the devices apart, also on one cable. A switch without this feature needs nothing here: the firewall moves the devices itself.",
    button("Add switch or access point", () => edit("vlan_switches")),
    draft.vlan_switches.length > 0 && simpleTable(["Name", "Address", "Status", ""], draft.vlan_switches.map((s, index) => [s.name, s.address, switchState(s), [
      canChange() && button("Set up", async () => { await askVlans(); switchSetup(s); }, "plain", { ariaLabel: `Set up ${s.name}` }), button("Edit", () => edit("vlan_switches", index), "plain", { ariaLabel: `Edit ${s.name}` }), button("Delete", () => remove("vlan_switches", index), "plain danger", { ariaLabel: `Delete ${s.name}` })]])),
    !draft.vlan_switches.length && h("p", { className: "soft" }, "None yet."),
    draft.vlan_switches.length > 0 && field("A device without a VLAN", h("select", { ariaLabel: "A device without a VLAN", onchange: (e) => { draft.vlan_others = e.target.value; save(); } },
      [["main", "Joins the main network"], ["refuse", "Is not let in"]].map(([value, text]) => h("option", { value, selected: value === draft.vlan_others }, text))), "What the switches are told about a device that you chose no VLAN for"),
    count > 0 && h("p", { className: "soft" }, `${count === 1 ? "1 device gets its VLAN" : `${count} devices get their VLAN`} from a switch or access point.`));
}

REMOVALS.vlan_switches = (item, notes) => {
  if (draft.vlan_switches.length > 1) return "It gets no answers any more. Take the RADIUS server out of its settings too, or it lets no new device in.";
  const macs = Object.keys(draft.device_vlans).filter((mac) => draft.device_vlans[mac].by === "switch");
  macs.forEach((mac) => { delete draft.device_vlans[mac]; notes.push(`${shownDevice(mac)} is no longer put into its VLAN.`); });
  return "It gets no answers any more. Take the RADIUS server out of its settings too, or it lets no new device in.";
};
