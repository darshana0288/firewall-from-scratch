"use strict";
/* Deleting something, together with everything that needs it. One question lists it all. */

const isInside = (ref, network) => {
  const [low, high] = ref.split("-").map((text) => text.trim()), [start, bits] = ref.split("/"), size = Number(network.split("/")[1]);
  if (high && IP.test(low)) return covers(network, low, "") && covers(network, high, "");
  return IP.test(start) && covers(network, start, "") && (!bits || Number(bits) >= size);
};

// The names that a rule has as its destination, also through a group. A hardware address does not work there.
function destinationNames() {
  const found = new Set([...draft.rules, ...draft.wan_choices].flatMap((r) => r.destination || []).concat(draft.vpn_groups.flatMap((g) => g.devices || [])));
  for (let size = -1; size !== found.size;) {
    size = found.size;
    draft.address_groups.filter((g) => found.has(g.name)).forEach((g) => g.members.forEach((member) => found.add(member)));
  }
  return found;
}

// Puts `to` in the place of a device, address, group or service, or takes it out. What would be left for nobody goes away too:
// an empty list means "any" in a rule, so a rule must never end up with one.
function takeAway(ref, to, notes, services = false) {
  const swap = (list) => [...new Set(list.flatMap((name) => name !== ref ? name : to ? to : []))];
  const each = (kind, keys, title, others = () => false) => {
    draft[kind] = draft[kind].filter((item) => {
      const used = keys.filter((key) => (item[key] || []).includes(ref));
      if (!used.length) return true;
      for (const key of used) item[key] = swap(item[key]);
      if (used.some((key) => !item[key].length) && !others(item)) {
        notes.push(`${title} “${item.name}” is deleted, because it was only for this.`);
        return false;
      }
      if (!to) notes.push(`${title} “${item.name}” stays, without it.`);
      return true;
    });
  };
  if (services) {
    each("rules", ["services"], "The rule");
    each("wan_choices", ["services"], "The internet choice");
    each("priorities", ["services"], "The priority");
    for (const g of draft.vpn_groups) if ((g.services || []).includes(ref)) {
      g.services = swap(g.services);
      if (g.services.length) { notes.push(`The VPN user group “${g.name}” stays, without it.`); continue; }
      g.networks = []; g.devices = [];  // an empty list would open every service
      notes.push(`The VPN user group “${g.name}” no longer reaches your networks, because only this service was open.`);
    }
    for (const s of [...draft.vpn_sites, ...draft.ipsec_sites, ...draft.openvpn_sites]) if ((s.services || []).includes(ref)) {
      s.services = swap(s.services);
      if (s.services.length) { notes.push(`The site “${s.name}” stays, without it.`); continue; }
      s.start = "here";
      notes.push(`Devices of the site “${s.name}” can no longer start connections to you, because only this service was open.`);
    }
    return;
  }
  const aims = destinationNames();
  if (to && MAC.test(to) && aims.has(ref)) to = null;
  each("rules", ["source", "destination"], "The rule");
  each("inside_rules", ["source", "destination"], "The rule inside a network");
  each("wan_choices", ["source", "destination"], "The internet choice");
  for (const g of draft.vpn_groups) if ((g.devices || []).includes(ref)) {
    g.devices = swap(g.devices);
    if (!to) notes.push(`The VPN user group “${g.name}” no longer reaches it.`);
  }
  each("priorities", ["devices"], "The priority");
  each("limits", ["devices"], "The speed limit", (l) => (l.networks || []).length > 0);
  each("network_templates", ["devices"], "The network template", () => true);
  draft.friction.forEach((d) => { if (d.address === ref) { d.devices = [ref]; delete d.address; } });
  each("friction", ["devices"], "Friction Mode");
  if (draft.guest_portal && (draft.guest_portal.exempt || []).includes(ref)) {
    draft.guest_portal.exempt = swap(draft.guest_portal.exempt);
    if (!to) notes.push("It is taken off the devices that need no sign-in on the page for guests.");
  }
  draft.isolated = swap(draft.isolated);
  draft.isolated_devices = draft.isolated_devices.filter((d) => {
    if (d.address !== ref) return true;
    if (to) d.address = to;
    else notes.push(`The isolated device “${d.name}” is deleted.`);
    return Boolean(to);
  });
  if (draft.dns_filter) {
    const now = dnsFilter();
    if (now.skip.includes(ref) && !to) notes.push("It is taken off the devices without the ad filter.");
    const allowed = now.allow_for.map((e) => ({ ...e, devices: e.devices.includes(ref) ? swap(e.devices) : e.devices }));
    // An entry for no device would allow the site for everyone.
    allowed.filter((e) => !e.devices.length).forEach((e) => notes.push(`${e.site} is no longer allowed for it.`));
    draft.dns_filter = { ...draft.dns_filter, skip: swap(now.skip), allow_for: allowed.filter((e) => e.devices.length) };
  }
  for (const group of [...draft.address_groups]) {
    if (!group.members.includes(ref)) continue;
    group.members = swap(group.members);
    if (group.members.length) { if (!to) notes.push(`The group “${group.name}” stays, without it.`); continue; }
    draft.address_groups = draft.address_groups.filter((other) => other !== group);
    notes.push(`The group “${group.name}” is deleted, because nothing else is in it.`);
    takeAway(group.name, null, notes);
  }
}

// Where the devices of a VLAN belong without it: the network on the same port, or else the first LAN with a fixed address.
function mainNetwork(name) {
  const fits = (port) => port && port !== name && ["LAN", "DMZ", "MGMT"].includes(draft.interfaces[port]) && (planned(draft, port) || {}).mode === "static";
  const vlan = draft.vlans.find((v) => vlanPort(v) === name);
  if (vlan && fits(vlan.port)) return vlan.port;
  return Object.keys(draft.interfaces).sort().find((port) => draft.interfaces[port] === "LAN" && fits(port)) || null;
}

// A fixed address goes to the main network, with the same last number if that one is free.
function moveReservation(r, home) {
  const address = home && planned(draft, home).address, service = home && draft.network_services[home];
  if (!address || !address.endsWith("/24") || !service || !service.dhcp) return null;
  const moved = [...address.split(".").slice(0, 3), r.address.split(".")[3]].join(".");
  const taken = [address.split("/")[0], ...draft.reservations.map((other) => other.address), ...draft.decoys.map((d) => d.address), ...allDevices().filter((d) => d.mac !== plainMac(r.mac)).map((d) => d.address)];
  return taken.includes(moved) ? null : moved;
}

// Everything that belongs to one network goes away with it. What is set for its devices goes along to the main network.
function takeNetworkAway(name, network, notes, home = null) {
  const there = network ? allDevices().filter((d) => covers(network, d.address, "")).map((d) => ({ ...d, name: nameOf(d.address) })) : [], follow = {};
  for (const d of there) if (d.mac && home) follow[d.address] = d.mac;
  if (draft.network_services[name]) notes.push(`${draft.network_services[name].dhcp ? "DHCP and DNS stop" : "DNS stops"} on it.`);
  if (network) {
    draft.reservations = draft.reservations.filter((r) => {
      if (!isInside(r.address, network)) return true;
      const old = r.address, moved = moveReservation(r, home);
      notes.push(moved ? `“${r.name}” gets the fixed address ${moved} instead of ${old}.` : `The fixed address ${old} of “${r.name}” is deleted.`);
      if (moved) r.address = follow[old] = moved;
      return Boolean(moved);
    });
    const without = (kind, title, has) => {
      draft[kind].filter(has).forEach((item) => notes.push(`${title} “${item.name}” is deleted.`));
      draft[kind] = draft[kind].filter((item) => !has(item));
    };
    for (const f of draft.port_forwards) {
      const to = follow[f.to_address];
      if (!to || !IP.test(to) || !["LAN", "DMZ"].includes(draft.interfaces[home])) continue;
      f.to_address = to;
      f.to_zone = draft.interfaces[home];
      notes.push(`The port forward “${f.name}” goes to ${to}.`);
    }
    without("port_forwards", "The port forward", (f) => isInside(f.to_address, network));
    without("one_to_one", "The 1:1 NAT", (n) => isInside(n.address, network));
    without("dns_names", "The name", (n) => isInside(n.address, network));
    without("decoys", "The decoy", (d) => isInside(d.address, network));
    without("routes", "The static route", (r) => isInside(r.gateway, network));
    without("guest_networks", "The guest network", (g) => isInside(g.address, network));
    for (const item of [...draft.addresses]) {
      if (!isInside(item.value, network)) continue;
      const to = follow[item.value];
      if (to && !(MAC.test(to) && destinationNames().has(item.name))) { item.value = to; continue; }
      draft.addresses = draft.addresses.filter((other) => other !== item);
      notes.push(`The saved address “${item.name}” is deleted.`);
      takeAway(item.name, null, notes);
    }
    const used = new Set([...draft.rules, ...draft.wan_choices].flatMap((r) => [...(r.source || []), ...(r.destination || [])])
      .concat(draft.limits.flatMap((l) => l.devices || []), draft.network_templates.flatMap((t) => t.devices || []), draft.priorities.flatMap((p) => p.devices || []), draft.friction.flatMap(slowDevices), draft.address_groups.flatMap((g) => g.members), draft.vpn_groups.flatMap((g) => g.devices || []),
        draft.isolated, draft.isolated_devices.map((d) => d.address), dnsFilter().skip, dnsFilter().allow_for.flatMap((e) => e.devices)));
    for (const ref of used) if (isInside(ref, network)) takeAway(ref, follow[ref] || null, notes);
  }
  for (const [kind, title] of [["limits", "The speed limit"], ["network_templates", "The network template"], ["vpn_groups", "The VPN user group"], ["inside_rules", "The rule inside a network"], ["vpn_sites", "The site"], ["ipsec_sites", "The site"], ["openvpn_sites", "The site"]]) {
    for (const item of draft[kind]) if ((item[kind.endsWith("_sites") ? "ours" : "networks"] || []).includes(name)) {
      const only = kind === "inside_rules" && item.networks.length === 1 || kind === "limits" && item.networks.length === 1 && !(item.devices || []).length || ["ipsec_sites", "openvpn_sites"].includes(kind) && item.ours.length === 1;
      notes.push(`${title} “${item.name}” ${only ? "is deleted, because it was only for this" : "stays, without it"}.`);
    }
  }
  for (const r of draft.rules) {
    const lists = [r.from_networks || [], r.to_networks || []].filter((list) => list.includes(name));
    if (lists.length) notes.push(`The rule “${r.name}” ${lists.some((list) => list.length === 1) ? "is deleted, because it was only for this" : "stays, without it"}.`);
  }
  moveVlan(name);
  if (!Object.keys(draft.network_services).length && !(name !== VPN && vpnOn())) {
    draft.friction = draft.friction.filter((d) => {
      if (slowSites(d).length) notes.push(`Friction Mode “${d.name}” is deleted, because it needs DNS from the firewall, and no network has that any more.`);
      return !slowSites(d).length;
    });
  }
  return there;
}

const someNames = (devices) => devices.length > 5 ? `${devices.slice(0, 5).map((d) => d.name).join(", ")} and ${devices.length - 5} more` : devices.map((d) => d.name).join(", ");

const REMOVALS = {
  vlans(item, notes) {
    const name = vlanPort(item), chosen = devicesOf(name), home = mainNetwork(name), there = takeNetworkAway(name, (planned(draft, name) || {}).address, notes, home);
    const target = home ? `your main network, ${draft.interfaces[home]} (${home})` : "another network";
    if (there.length) notes.unshift(`${there.length === 1 ? "1 device is" : `${there.length} devices are`} in it now: ${someNames(there)}. ${home ? `What is set for them goes along to ${draft.interfaces[home]} (${home}).` : ""}`.trim());
    const others = chosen.filter((mac) => !there.some((d) => d.mac === mac));
    if (others.length) notes.push(`${others.map(shownDevice).join(", ")} ${others.length === 1 ? "does" : "do"} not move into it any more.`);
    if (there.length + others.length && there.every((d) => chosen.includes(d.mac))) return `The firewall puts them back into ${target}. ${RECONNECT}`;
    return `The devices that your switch, your WiFi network or a virtual machine puts into it have no network then. Take the number ${item.id} away there to put them into ${target}.`;
  },
  vpn_devices(item, notes) {
    takeAway(item.address, null, notes);
    return `Whoever uses this key can no longer connect${item.user ? ` with it. ${item.user} keeps ${keysOf(item.user).length > 1 ? "the other keys" : "no key"}` : ""}.`;
  },
  vpn_users(item, notes) {
    const keys = keysOf(item.name);
    keys.forEach((key) => takeAway(key.address, null, notes));
    takeAway(item.name, null, notes);
    draft.vpn_devices = draft.vpn_devices.filter((key) => key.user !== item.name);
    return keys.length ? `${keys.length === 1 ? "The key" : "The keys"} ${keys.map((key) => key.name).join(", ")} ${keys.length === 1 ? "stops" : "stop"} working. To block this person only for a while, turn the user off instead.` : "";
  },
  vpn_groups(item, notes) {
    const users = usersIn(item.name);
    users.forEach((u) => { u.groups = u.groups.filter((name) => name !== item.name); });
    if (users.length) notes.push(`${users.map((u) => u.name).join(", ")} ${users.length === 1 ? "stays a user" : "stay users"}, but ${users.length === 1 ? "loses" : "lose"} what this group allows.`);
    takeAway(item.name, null, notes);
  },
  notices(item, notes) {
    if (!draft.auto_backup || draft.auto_backup.notice !== item.name) return;
    draft.auto_backup = null;
    notes.push("The automatic backup stops, because it uses this mailbox.");
  },
  port_groups(item, notes) {
    const name = groupPort(item), [first, ...others] = item.ports;
    if (usesPort(name)) notes.push(`${first} takes over the zone, the address and the VLANs. ${others.join(", ")} ${others.length === 1 ? "is" : "are"} not used any more, so nothing works there until you give ${others.length === 1 ? "it" : "them"} a zone.`);
    movePort(name, first);
  },
  ipsec_sites(item) { return `${item.networks.join(", ")} and your networks no longer reach each other.`; },
  openvpn_sites(item) { return `${item.networks.join(", ")} and your networks no longer reach each other. To connect it again, you need its file again.`; },
  vpn_sites(item) { return `${item.networks.join(", ")} and your networks no longer reach each other. If you connect it again, the router there may need a new key.`; },
  vpn_services(item, notes) {
    draft.network_templates.filter((t) => t.service === item.name).forEach((t) => {
      delete t.service;
      notes.push(`The devices with the network template “${t.name}” use your normal internet connection from then on, without this VPN. Sites see your own address.`);
    });
    return "The firewall forgets the key of this service. To use it again, add its file again.";
  },
  addresses(item, notes) { takeAway(item.name, null, notes); },
  address_lists(item, notes) { takeAway(item.name, null, notes); },
  address_groups(item, notes) { takeAway(item.name, null, notes); },
  services(item, notes) { takeAway(item.name, null, notes, true); },
};

// Shows what happens, and does it after one click. `work` changes the draft, fills the notes and can return one more sentence.
function askRemoval(title, submit, work) {
  const plan = () => { const notes = []; return { notes, more: work(notes) }; };
  const before = clone(draft), { notes, more } = plan();
  draft = before;
  const go = async () => {
    const kept = clone(draft);
    plan();
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = kept; throw error; }
    save();
  };
  // What loses one thing after the other can end up deleted: then only that is said.
  const last = [...new Set(notes)].filter((note) => !note.endsWith(" stays, without it.") || !notes.some((other) => other.startsWith(note.replace(" stays, without it.", " is deleted"))));
  dialog(title, (close) => form([
    last.length > 0 && h("ul", { className: "effects" }, last.map((note) => h("li", {}, note))),
    more && h("p", {}, more),
    h("p", { className: "soft" }, "Nothing changes until you apply it."),
  ].filter(Boolean), submit, async () => { await go(); close(); }, close));
}

function remove(kind, index) {
  const { name } = draft[kind][index], work = (notes) => {
    const item = draft[kind].find((other) => other.name === name);
    const more = REMOVALS[kind] && REMOVALS[kind](item, notes);
    draft[kind] = draft[kind].filter((other) => other.name !== name);
    return more;
  };
  const before = clone(draft), notes = [], more = work(notes);
  if (!notes.length && !more) return save();  // nothing else needs it
  draft = before;
  askRemoval(`Delete ${(KINDS[kind] || {}).title || (kind === "port_groups" ? "the group of ports" : "this")} “${name}”?`, "Delete", work);
}

const removeVpn = () => askRemoval("Delete the VPN?", "Delete", (notes) => {
  const count = draft.vpn_devices.length, network = draft.vpn.address;
  if (count) notes.push(`${countOf(count, "key")} can no longer connect: ${draft.vpn_devices.map((d) => d.name).join(", ")}.`);
  draft.vpn_sites.forEach((s) => notes.push(`The site “${s.name}” is no longer connected.`));
  for (const [kind, title, has] of [["rules", "The rule", (r) => r.src_zone === "VPN" || r.dst_zone === "VPN"], ["outbound_nat", "The outbound translation", (n) => n.src_zone === "VPN"]]) {
    draft[kind].filter(has).forEach((item) => notes.push(`${title} “${item.name}” is deleted.`));
    draft[kind] = draft[kind].filter((item) => !has(item));
  }
  takeNetworkAway(VPN, network, notes);
  for (const { name } of [...draft.vpn_users, ...draft.vpn_groups]) takeAway(name, null, notes);
  Object.assign(draft, { vpn: null, openvpn: null, ike: null, vpn_devices: [], vpn_users: [], vpn_groups: [], vpn_sites: [] });
  return "To only switch it off and keep its users, choose Change instead.";
});

const stopUsing = (name) => askRemoval(`Stop using ${networkName(name)}?`, "Stop using it", (notes) => {
  const there = takeNetworkAway(name, (planned(draft, name) || {}).address, notes);
  if (there.length) notes.unshift(`${there.length === 1 ? "1 device loses" : `${there.length} devices lose`} the connection: ${someNames(there)}.`);
  return "A port without a zone is blocked.";
});
