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
  if (draft.interfaces[port] && !planned(draft, port)) throw new Error(`The address of ${port} is set in the system. Under Interfaces, give it an address here first. Then the group can take it over.`);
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

/* ---------- signing in at a port ---------- */

const LOGIN_METHODS = { tls: "Certificate (EAP-TLS)", peap: "Password (PEAP)", ttls: "Password (EAP-TTLS)", md5: "Password (MD5, old)" };

function loginState(port) {
  if (!same(draft.port_logins[port], (active().port_logins || {})[port])) return h("span", { className: "soft" }, "Not applied yet");
  const found = (live.interfaces.find((i) => i.name === port) || {}).login;
  return found && found.open ? h("span", { className: "allow" }, "Signed in") : h("span", { className: "deny" }, (found && found.problem) || "Signing in…");
}

function editPortLogin(port = null) {
  const old = port ? draft.port_logins[port] : null, choices = realPorts().filter((name) => !groupOf(name) && !draft.port_logins[name]);
  if (!old && !choices.length) return toast("There is no port left that could sign in.");
  const password = field("Password", input("password", { type: "password", autocomplete: "new-password", placeholder: old && old.method !== "tls" ? "Saved. Type here only to change it" : "" }));
  const files = h("input", { type: "file", multiple: true, accept: ".pem,.crt,.cer,.key,.txt" });
  const filesTitle = document.createTextNode(""), filesField = field(filesTitle, files, " ");
  const show = (method) => {
    password.hidden = method === "tls";
    filesField.hidden = method === "md5";
    filesField.lastChild.textContent = method === "tls" ? "Our certificate, its private key, and the certificate of the other side, as text files (PEM). They can also be in one file" : "Without it, whoever is at the other end of the cable can ask for the password. Your provider or your company has this file";
    filesTitle.textContent = method === "tls" ? "Certificates and key" : "Certificate of the other side";
  };
  show(old ? old.method : "tls");
  dialog(old ? `Sign-in at ${port}` : "Sign in at a port", (close) => form([
    !old && field("Port", h("select", { name: "port" }, choices.map((name) => h("option", { value: name, selected: draft.interfaces[name] === "WAN" }, name + (draft.interfaces[name] ? ` (${draft.interfaces[name]})` : ""))))),
    field("How", h("select", { name: "method", onchange: (e) => show(e.target.value) }, Object.entries(LOGIN_METHODS).map(([value, text]) => h("option", { value, selected: Boolean(old) && old.method === value }, text))), "Your provider or the administrator of the other side tells you"),
    field("User name", input("user", { value: old ? old.user : "", autocomplete: "off" }), "With a certificate, often the name in it, or a hardware address"),
    password, filesField,
    h("p", { className: "hint" }, "Passwords and keys are saved on the firewall only. They are not in backups."),
  ].filter(Boolean), "Save to draft", async (data) => {
    const method = data.get("method"), name = port || data.get("port"), user = data.get("user").trim();
    if (!user) throw new Error("Enter the user name.");
    const texts = method === "md5" ? [] : await Promise.all([...files.files].map((file) => file.text()));
    const typed = method !== "tls" && data.get("password"), keep = old && old.method === method && !typed && !texts.length;
    if (method !== "tls" && !typed && !keep) throw new Error(texts.length ? "Type the password again, because it is saved together with the certificate." : "Enter the password.");
    const secret = keep ? old.secret : (await call("/api/port-login", { method, password: typed || "", certificates: texts.join("\n") })).secret;
    const before = clone(draft);
    draft.port_logins = { ...draft.port_logins, [name]: { method, user, secret } };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}

const portLoginPart = () => part("Sign-in at a port (802.1X)", "Only if your provider, or the switch that the firewall is connected to, lets nothing through before a sign-in. Most do not ask for this.",
  canChange() && button("Set up a sign-in", () => editPortLogin()),
  Object.keys(draft.port_logins).length > 0 && simpleTable(["Port", "User name", "How", "Status", ""], Object.entries(draft.port_logins).sort().map(([port, item]) => [port, item.user, LOGIN_METHODS[item.method], loginState(port),
    canChange() && [button("Change", () => editPortLogin(port), "plain", { ariaLabel: `Change the sign-in at ${port}` }), button("Turn off", () => { const { [port]: gone, ...rest } = draft.port_logins; draft.port_logins = rest; save(); }, "plain danger", { ariaLabel: `Turn off the sign-in at ${port}` })]])));
