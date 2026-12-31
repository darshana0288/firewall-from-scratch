"use strict";
/* Two firewalls: one works, the other one waits and takes over. */

let partner = {};
const cableChoices = () => tellable().filter((name) => name !== VPN);
const hostOf = (address) => address.split("/")[0], sizeOf = (address) => address.split("/")[1];
const plusOne = (address, by) => { const parts = hostOf(address).split("."); parts[3] = String((Number(parts[3]) + by) % 254 || 1); return parts.join("."); };

// With a pair, every fixed address belongs to one machine, and a shared one next to it to both. A new network gets its addresses here.
function sharePorts() {
  const pair = draft.pair;
  if (!pair || pair.second) return;
  const fixed = Object.keys(draft.interface_addresses).filter((name) => name !== pair.port && draft.interfaces[name] && planned(draft, name).mode === "static"), addresses = {};
  for (const name of fixed) {
    if (pair.addresses[name]) { addresses[name] = pair.addresses[name]; continue; }
    const given = planned(draft, name).address;
    if (!/^[0-9.]+\/[0-9]+$/.test(given)) continue;  // the check says what is wrong with it
    draft.interface_addresses[name] = { ...planned(draft, name), address: `${plusOne(given, 1)}/${sizeOf(given)}` };
    addresses[name] = { shared: hostOf(given), other: plusOne(given, 2) };
  }
  draft.pair = { ...pair, addresses };
}

function pairStatus() {
  if (!same(draft.pair, active().pair)) return "Not applied yet";
  const seen = partner.seen && Date.now() / 1000 - partner.seen < 30;
  return [h("span", { className: partner.active ? "allow" : "" }, partner.active === undefined ? "Starting" : partner.active ? "This firewall works" : "This firewall waits, the other one works"), h("br", {}),
    h("small", {}, partner.problem ? h("span", { className: "deny" }, partner.problem) : seen ? partner.same ? "The second one is there and has the same settings" : "The second one is getting the settings" : "No word from the other one yet")];
}

function pairPart() {
  const now = draft.pair, about = "A second machine with this firewall takes over within a few seconds if this one breaks, and open connections go on. Both need the same number of ports with the same names, connected to the same networks, and one cable between the two.";
  if (!now) return part("Two firewalls", about, null, h("div", { className: "choices" }, button("This is the first one", editPair, "", { ariaLabel: "Set up this firewall as the first of two" }), button("This is the second one", editSecond, "", { ariaLabel: "Set up this firewall as the second of two" })));
  return part("Two firewalls", about, null,
    now.second && h("p", { className: "notice" }, "This is the second firewall. Change the settings on the first one. What you change here is replaced within seconds."),
    simpleTable(["This one", "Cable between the two", "Status", ""], [[now.second ? "The second one" : "The first one", `${networkName(now.port)}, the other one is ${now.peer}`, pairStatus(),
      [button("Change", now.second ? editSecond : editPair, "plain", { ariaLabel: "Change the pair of firewalls" }), button("End the pair", endPair, "plain danger")]]]),
    Object.keys(now.addresses || {}).length > 0 && simpleTable(["Network", "Address that devices use", "This firewall", "The other one"], Object.entries(now.addresses).map(([name, entry]) => [networkName(name), entry.shared, hostOf((planned(draft, name) || { address: "" }).address || ""), entry.other])));
}

function endPair() {
  const { second, addresses } = draft.pair;
  if (!second) for (const [name, entry] of Object.entries(addresses || {})) {
    const plan = planned(draft, name);
    if (plan && plan.address) draft.interface_addresses[name] = { ...plan, address: `${entry.shared}/${sizeOf(plan.address)}` };
  }
  draft.pair = null;
  save();
  toast(second ? "This firewall keeps its own addresses. End the pair on the first one too." : "This firewall gets the shared addresses back. Turn off the second one, or end the pair there too.");
}

const cableField = (old) => field("Port with the cable between the two", h("select", { name: "port" }, cableChoices().map((name) => h("option", { value: name, selected: name === old }, `${networkName(name)}, ${planned(draft, name).address}`))), "A port of its own with a fixed address, for example 10.9.0.1/30, and nothing else on it");
const noCable = (close) => h("div", { className: "stack" }, h("p", {}, "First give a free port a zone and a fixed address, for example MGMT and 10.9.0.1/30. On the second firewall it is 10.9.0.2/30. The cable between the two goes there."), h("div", { className: "actions" }, button("Close", close, "main")));
const pairSecret = (old) => field("Secret", input("secret", { type: "password", autocomplete: "new-password", placeholder: old ? "Saved. Type here only to change it" : "" }), "12 characters or more, the same on both. The passwords in your settings travel locked with it");

async function keepPair(before, close) {
  try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
  close();
  save();
}

function editSecond() {
  const old = draft.pair || {};
  dialog("This is the second firewall", (close) => !cableChoices().length ? noCable(close) : form([
    h("p", {}, "It gets all its settings from the first one, also the addresses of its ports. Only the users who sign in here stay its own."),
    cableField(old.port), field("Address of the first one on this cable", input("peer", { value: old.peer || "" }), "For example 10.9.0.1"), pairSecret(old.secret),
  ], "Save to draft", async (data) => {
    const secret = await secretFrom(data, old.secret, 12, 200, "Secret"), before = clone(draft);
    draft.pair = { ...old, second: true, port: data.get("port"), peer: data.get("peer").trim(), secret };
    await keepPair(before, close);
  }, close));
}

function editPair() {
  const old = draft.pair || { addresses: {} };
  dialog("This is the first firewall", (close) => {
    if (cableChoices().length < 2) return noCable(close);
    const rows = h("div", { className: "stack" }), port = cableField(old.port), select = port.querySelector("select");
    const show = () => rows.replaceChildren(...Object.keys(draft.interface_addresses).filter((name) => name !== select.value && draft.interfaces[name] && planned(draft, name).mode === "static").sort().map((name) => {
      const own = planned(draft, name).address, entry = old.addresses[name];
      return h("fieldset", {}, h("legend", {}, networkName(name)), h("div", { className: "both" },
        field("Shared", input(`shared ${name}`, { value: entry ? entry.shared : hostOf(own) })), field("This one", input(`own ${name}`, { value: entry ? hostOf(own) : plusOne(own, 1) })), field("The second one", input(`other ${name}`, { value: entry ? entry.other : plusOne(own, 2) }))));
    }));
    select.addEventListener("change", show);
    show();
    return form([port, field("Address of the second one on this cable", input("peer", { value: old.peer || plusOne(planned(draft, select.value).address, 1) })), pairSecret(old.secret),
      h("p", {}, "Devices keep using the shared address, which is the present one of this firewall. Each machine also needs one of its own. Choose free ones, outside of what DHCP gives out."), rows,
    ], "Save to draft", async (data) => {
      const secret = await secretFrom(data, old.secret, 12, 200, "Secret"), before = clone(draft), addresses = {};
      for (const [key, value] of data.entries()) {
        const [what, name] = key.split(" ");
        if (what === "own") draft.interface_addresses[name] = { ...planned(draft, name), address: `${value.trim()}/${sizeOf(planned(draft, name).address)}` };
        else if (["shared", "other"].includes(what) && name) addresses[name] = { ...addresses[name], [what]: value.trim() };
      }
      draft.pair = { second: false, port: data.get("port"), peer: data.get("peer").trim(), secret, addresses };
      await keepPair(before, close);
    }, close);
  });
}
