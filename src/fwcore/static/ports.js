"use strict";
/* Several network ports that work as one: like a switch, or as one faster or safer line. */

const GROUP_START = { switch: "sw-", lacp: "lag-", backup: "lag-" };
const GROUP_KIND = { switch: "Switch", lacp: "Faster line (LACP)", backup: "Line with a spare" };
const groupPort = (g) => GROUP_START[g.kind] + g.name;
const groupOf = (port, config = draft) => config.port_groups.find((g) => g.ports.includes(port));
const isGroupPort = (name) => /^(sw|lag)-/.test(name);
const goneGroup = (name) => isGroupPort(name) && !draft.port_groups.some((g) => groupPort(g) === name);
const usesPort = (port) => Boolean(draft.interfaces[port] || planned(draft, port) || draft.vlans.some((v) => v.port === port));

// The sockets of this machine: no VLANs, tunnels or groups.
const realPorts = () => live.interfaces.map((i) => i.name).filter((name) => ![VPN, OPENVPN, IKE, "ipsec0", "lo"].includes(name) && !name.includes(".") && !isGroupPort(name) && !name.startsWith("vpnout-") && !name.startsWith(OPENVPN_SITE) && !/^(ppp|docker|br-|veth|virbr)/.test(name)).sort();

// Everything that is set for a port goes along to another one, with its VLANs.
function movePort(from, to) {
  if (from === to) return;
  for (const v of draft.vlans.filter((other) => other.port === from)) {
    const old = vlanPort(v);
    v.port = to;
    moveVlan(old, vlanPort(v));
  }
  moveVlan(from, to);
}

function checkMove(port) {
  if (draft.interfaces[port] && !planned(draft, port)) throw new Error(`The address of ${port} is set in Ubuntu. Under Interfaces, give it an address here first. Then the group can take it over.`);
}

function editPortGroup(index = null) {
  const old = index === null ? null : draft.port_groups[index], known = realPorts(), choices = [...new Set([...known, ...(old ? old.ports : [])])].filter((port) => !groupOf(port) || groupOf(port) === old).sort();
  if (choices.length < 2) return toast("This needs at least two network ports that are in no other group.");
  const about = (port) => old && old.ports.includes(port) ? "In this group" : draft.interfaces[port] ? `${draft.interfaces[port]}${planned(draft, port) && planned(draft, port).address ? `, ${planned(draft, port).address}` : ""}` : usesPort(port) ? "In use" : known.includes(port) ? "Not used" : "Missing";
  const apart = h("label", { className: "check" }, h("input", { type: "checkbox", name: "apart", checked: Boolean(old && old.apart) }), "Keep the ports apart: their devices reach the firewall and the internet, but not each other");
  const hint = h("p", { className: "notice" });
  const show = (kind) => {
    apart.hidden = kind !== "switch";
    hint.textContent = { switch: "The firewall does not check traffic between two ports of a switch. For that, use separate networks.",
      lacp: "The switch at the other end needs LACP on the same ports. On UniFi it is called aggregation. One download still uses one cable, several share them.",
      backup: "One cable works, and another one takes over when it fails. The other end needs no setting." }[kind];
  };
  show(old ? old.kind : "switch");
  dialog(old ? `Change ${old.name}` : "Use several ports as one", (close) => form([
    field("Name", input("name", { value: old ? old.name : "", maxLength: 10 }), "For example lan or office, up to 10 characters"),
    field("They work as", h("select", { name: "kind", onchange: (e) => show(e.target.value) }, Object.entries({ switch: "A switch: devices at every port are in one network", lacp: "One faster line to a switch (LACP)", backup: "One line with a spare cable" }).map(([value, text]) => h("option", { value, selected: Boolean(old) && old.kind === value }, text)))),
    h("fieldset", { className: "picks" }, h("legend", {}, "Ports"), choices.map((port) => h("label", {}, h("input", { type: "checkbox", name: "ports", value: port, checked: Boolean(old) && old.ports.includes(port) }), h("span", {}, h("strong", {}, port), h("small", {}, about(port)))))),
    apart, hint,
    !old && h("p", { className: "soft" }, "If one of the ports is in use, its zone, address, DHCP and VLANs move to the group."),
  ].filter(Boolean), "Save to draft", async (data) => {
    const item = { name: data.get("name").trim(), kind: data.get("kind"), ports: data.getAll("ports").sort() }, name = groupPort(item);
    if (item.kind === "switch" && data.has("apart")) item.apart = true;
    if (item.ports.length < 2) throw new Error("Choose at least two ports.");
    refuseTwice("port_groups", item, old);
    const used = item.ports.filter(usesPort);
    if (used.length > 1) throw new Error(`${used.join(" and ")} are both in use. Take the zone and the VLANs away from all but one of them first.`);
    if (used.length && old && usesPort(groupPort(old))) throw new Error(`${used[0]} is in use. Under Interfaces, take its zone away first.`);
    used.forEach(checkMove);
    const before = clone(draft);
    if (old) { draft.port_groups[index] = item; movePort(groupPort(old), name); } else draft.port_groups.push(item);
    if (used.length) movePort(used[0], name);
    sharePorts();
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
    if (!draft.interfaces[name]) toast(`Now choose a zone and an address for ${name} under Interfaces.`);
  }, close));
}

function portState(g) {
  return g.ports.map((port, n) => {
    const found = live.interfaces.find((i) => i.name === port);
    return [n > 0 && h("br", {}), `${port} `, h("small", {}, found ? found.up ? "connected" : "down" : "missing")];
  });
}

const portsPart = () => (draft.port_groups.length > 0 || realPorts().length > 1) && part("Several ports as one", "Put ports together like a switch, so that devices at each of them are in one network. Or use two cables to a switch as one line.",
  button("Put ports together", () => editPortGroup()),
  table("port_groups", [["Name", (g) => [g.name, h("br", {}), h("small", {}, groupPort(g))]], ["Works as", (g) => [GROUP_KIND[g.kind], g.apart && [h("br", {}), h("small", {}, "ports kept apart")]]], ["Ports", portState],
    ["", (g) => [!active().port_groups.some((other) => same(other, g)) && h("small", {}, "not applied yet "), canChange() && button("Change", () => editPortGroup(draft.port_groups.indexOf(g)), "plain", { ariaLabel: `Change the ports of ${g.name}` })]]],
  "Each port works on its own.", false, false));
