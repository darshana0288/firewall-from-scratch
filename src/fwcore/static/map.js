"use strict";
/* The network as a picture: the internet, the firewall, and behind it every network with its devices. */

const MAP_SHOWS = 12;  // devices in one network; the list has all

const mapState = (good, text) => h("span", { className: good === null ? "soft" : good ? "allow" : "deny" }, text);

const mapBox = (title, state, lines, open, ...more) => h("div", { className: "map-box" },
  h("div", { className: "map-title" }, open ? h("button", { type: "button", className: "name", onclick: open }, title) : h("strong", {}, title), state),
  lines.filter(Boolean).map((line) => h("small", { className: "soft" }, line)), ...more);

function mapInternet(name) {
  const found = live.interfaces.find((i) => i.name === name), used = dash.live && (dash.live.through || dash.live.ports[0]);
  return mapBox(name, mapState(Boolean(found && found.up), found ? found.up ? "Connected" : "Down" : "Missing"),
    [found && found.addresses.join(", "), Object.values(active().interfaces).filter((zone) => zone === "WAN").length > 1 && (used === name ? "In use" : "Not in use now")], () => go("Network"));
}

function mapDevice(d) {
  const stopped = blockedDevice(d.address, active()), name = nameOf(d.address);
  return h("li", {}, h("button", { type: "button", className: d.online ? "map-device" : "map-device away", title: `${name}, ${d.address}`, onclick: () => showDevice(d.address) },
    h("span", { className: "portrait" }, picture(deviceKind(d), "device-art tiny"), h("i", { className: `presence ${stopped ? "stop" : d.online ? "on" : ""}` })),
    h("span", {}, name, h("small", { className: "soft" }, stopped ? "Blocked" : d.online ? d.address : "Offline"))));
}

function mapNetwork(name, devices) {
  const found = live.interfaces.find((i) => i.name === name), vlan = active().vlans.find((v) => vlanPort(v) === name), group = active().port_groups.find((g) => groupPort(g) === name), online = devices.filter((d) => d.online).length;
  const shown = [...devices].sort((a, b) => b.online - a.online || nameOf(a.address).localeCompare(nameOf(b.address), undefined, { numeric: true })).slice(0, MAP_SHOWS);
  return mapBox(networkName(name), mapState(Boolean(found && found.up), found ? found.up ? "Connected" : "Down" : "Missing"),
    [found && found.addresses.join(", "), vlan ? `VLAN ${vlan.id} on ${vlan.port}` : group ? `Ports ${group.ports.join(", ")}` : null, devices.length ? `${online} online, ${devices.length - online} offline` : "No devices"],
    () => { filter.network = devices.length ? name : ""; filter.shape = "list"; render(); },
    shown.length > 0 && h("ul", { className: shown.length > 6 ? "map-devices two" : "map-devices" }, shown.map(mapDevice)),
    devices.length > shown.length && button(`${devices.length - shown.length} more`, () => { filter.network = name; filter.shape = "list"; render(); }, "plain", { ariaLabel: `Show all devices in ${networkName(name)}` }));
}

// Whatever is connected through the internet: people with the VPN, and other places.
function mapFar() {
  const now = active(), people = now.vpn && now.vpn.enabled !== false ? now.vpn_devices : [], there = people.filter(isConnected);
  const sites = [...now.vpn_sites.map((s) => [s, "WireGuard", isConnected(s)]), ...now.ipsec_sites.map((s) => [s, "IPsec", Boolean(((vpn.ipsec || {})[s.name] || {}).connected)]), ...now.openvpn_sites.map((s) => [s, "OpenVPN", Boolean(((vpn.openvpn_sites || {})[s.name] || {}).connected)])]
    .filter(([s]) => s.enabled !== false);
  return [people.length > 0 && mapBox("VPN", mapState(there.length ? true : null, there.length ? "Connected" : "Nobody now"), [`${countOf(people.length, "key")}, ${there.length} connected`], () => go("VPN"),
    there.length > 0 && h("ul", { className: "map-devices" }, there.slice(0, MAP_SHOWS).map((d) => mapDevice({ ...d, mac: "", maker: "", interface: VPN, online: true })))),
  ...sites.map(([s, how, works]) => mapBox(s.name, mapState(works, works ? "Connected" : "Not connected"), [`Site with ${how}`, s.networks.join(", ")], () => go("VPN")))].filter(Boolean);
}

function networkMap() {
  const zones = active().interfaces, all = inside(), wans = Object.keys(zones).filter((name) => zones[name] === "WAN").sort(), far = mapFar();
  const order = ["LAN", "DMZ", "MGMT"], names = Object.keys(zones).filter((name) => zones[name] !== "WAN").sort((a, b) => order.indexOf(zones[a]) - order.indexOf(zones[b]) || a.localeCompare(b));
  const lost = all.filter((d) => !names.includes(d.interface));
  return h("div", { className: "map" },
    h("h2", {}, "Internet"),
    h("div", { className: "map-row" }, wans.length ? wans.map(mapInternet) : mapBox("No internet port", null, ["Choose one on the page Network."], () => go("Network"))),
    h("div", { className: "map-line" }),
    h("div", { className: "map-row" }, h("div", { className: "map-box map-self" }, h("strong", {}, dash.machine.name), h("small", { className: "soft" }, "This firewall"))),
    h("div", { className: "map-line" }),
    h("h2", {}, "Your networks"),
    h("div", { className: "map-row" }, names.map((name) => mapNetwork(name, all.filter((d) => d.interface === name)))),
    lost.length > 0 && [h("p", { className: "soft" }, "Not seen lately, so their network is not known:"), h("ul", { className: "map-devices wide" }, lost.slice(0, MAP_SHOWS).map(mapDevice))],
    far.length > 0 && [h("h2", {}, "Connected through the internet"), h("div", { className: "map-row" }, far)]);
}
