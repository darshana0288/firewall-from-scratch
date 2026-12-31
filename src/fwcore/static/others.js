"use strict";
/* Several firewalls on one page: this one asks the others how they are. */

let others = {};

const otherLink = (o) => `https://${o.address}${(o.port || 443) === 443 ? "" : `:${o.port}`}/`;

// The code has the port, the fingerprint of the certificate, and a key that can only read.
function readCode(text) {
  try {
    const found = JSON.parse(atob(text.trim().replace(/^fw1\./, "").replaceAll("-", "+").replaceAll("_", "/")));
    if (/^fw1\./.test(text.trim()) && found.port && /^[0-9a-f]{64}$/.test(found.certificate) && /^[\w-]{43}$/.test(found.token)) return found;
  } catch { /* said below */ }
  throw new Error("This is not the code of a firewall. On the other firewall, open this page and choose “Make a code”.");
}

function editOther(index = null) {
  const old = index === null ? null : draft.other_firewalls[index];
  dialog(old ? `Change ${old.name}` : "Add a firewall", (close) => form([
    !old && h("p", {}, "First open this page on the other firewall and choose “Make a code” there. Then come back with the code."),
    field("Name", input("name", { value: old ? old.name : "" }), "Where it is, for example office or cabin. Letters, digits, - and _"),
    field("Its address", input("address", { value: old ? old.address : "" }), "By which this firewall reaches it, best through a VPN between the two, for example 192.168.70.1"),
    field("Port", input("port", { value: old ? old.port : "", placeholder: "443" }), "Leave it empty for the one in the code"),
    field("Code", input("code", { type: "password", autocomplete: "off", placeholder: old ? "Saved. Paste here only a new one" : "" }), "It starts with fw1"),
  ].filter(Boolean), "Save to draft", async (data) => {
    const text = data.get("code").trim(), code = text ? readCode(text) : null;
    if (!code && !old) throw new Error("Paste the code of the other firewall.");
    const item = { name: data.get("name").trim(), address: data.get("address").trim(), port: data.get("port").trim() ? numberOr(data.get("port").trim()) : code ? code.port : old.port, certificate: code ? code.certificate : old.certificate, secret: old && old.secret };
    refuseTwice("other_firewalls", item, old);
    if (code) item.secret = (await call("/api/secret", { value: code.token })).secret;
    return tryDraft("other_firewalls", old ? draft.other_firewalls.map((other, n) => n === index ? item : other) : [...draft.other_firewalls, item], close);
  }, close));
}

function otherState(o) {
  if (!active().other_firewalls.some((other) => same(other, o))) return h("span", { className: "soft" }, "Not applied yet");
  const now = others[o.name];
  if (!now || now.ok === null) return h("span", { className: "soft" }, "Asking…");
  if (now.ok) return [h("span", { className: "allow" }, "Works"), now.found.pending && [h("br", {}), h("small", {}, "A change waits for its confirm")], now.found.warnings > 0 && [h("br", {}), h("small", {}, now.found.warnings === 1 ? "1 warning" : `${now.found.warnings} warnings`)]];
  return [h("span", { className: "deny" }, now.problem[0].toUpperCase() + now.problem.slice(1)), now.seen && [h("br", {}), h("small", {}, `Last answer ${new Date(now.seen * 1000).toLocaleString()}`)]];
}

const otherFound = (o) => (others[o.name] || {}).found || {};
const otherInternet = (o) => { const f = otherFound(o); return f.internet === undefined ? "" : f.internet ? [h("span", { className: "allow" }, "Works"), h("br", {}), h("small", {}, `${speed(f.down || 0)} down, ${speed(f.up || 0)} up${f.latency ? `, ${milliseconds(f.latency)}` : ""}`)] : h("span", { className: "deny" }, "Gone"); };
const otherMachine = (o) => { const f = otherFound(o); return f.uptime === undefined ? "" : [`Version ${f.version}`, h("br", {}), h("small", {}, [f.processor !== undefined && `processor ${percent(f.processor)}`, f.memory !== undefined && `memory ${percent(f.memory)}`, `on for ${lasting(f.uptime).toLowerCase()}`].filter(Boolean).join(", "))]; };

async function makeCode() {
  let made;
  try { made = await call("/api/watched/code", {}); } catch (error) { return toast(error.message); }
  draft.watched_by = made.keep;
  save();
  dialog("The code of this firewall", (close) => [
    h("p", {}, "Copy it to the other firewall, page Other firewalls, “Add a firewall”. It is shown only now, and it counts after you apply the draft here. An older code stops counting then."),
    h("textarea", { readOnly: true, rows: 5, value: made.code, ariaLabel: "Code", onclick: (e) => e.target.select() }),
    h("p", { className: "soft" }, "Whoever has it, and reaches this page, sees if this firewall works, its version, how busy it is, and how many devices there are. Nothing else, and it changes nothing."),
    h("div", { className: "actions" }, button("Copy", () => navigator.clipboard.writeText(made.code).then(() => toast("Copied."))), button("Done", close, "main"))]);
}

const othersPage = () => [
  h("h1", {}, "Other firewalls"),
  part("Firewalls that this one watches", "See at a glance if your firewalls at other places work. To change something there, open its page.", canChange() && button("Add a firewall", () => editOther(), "main"),
    table("other_firewalls", [["Name", (o) => [h("a", { href: otherLink(o), target: "_blank", rel: "noreferrer" }, o.name), h("br", {}), h("small", {}, o.address)]], ["Status", otherState], ["Internet", otherInternet], ["Devices there", (o) => otherFound(o).devices ?? ""], ["Machine", otherMachine],
      ["", (o) => canChange() && button("Change", () => editOther(draft.other_firewalls.indexOf(o)), "plain", { ariaLabel: `Change ${o.name}` })]], "None yet.", false, false),
    draft.other_firewalls.length > 0 && h("p", { className: "soft" }, "It asks every 30 seconds. On the page Alerts you can choose to get a message when one does not answer.")),
  part("Let another firewall watch this one", "Make a code here, and give it to the other firewall. Its address must also be allowed to reach this page, for example through a VPN between the two.", null,
    h("p", {}, draft.watched_by ? "A code counts here. " : "Nobody watches this firewall. ", unapplied("watched_by")),
    h("div", { className: "actions" }, session.role === "Admin" && button("Make a code", makeCode), draft.watched_by && canChange() && button("Stop", () => { draft.watched_by = null; save(); }, "plain danger", { ariaLabel: "Stop letting others watch this firewall" }))),
  part("Settings for other firewalls", "The firewalls that watch this one can take these over, so that you set them only once. Whoever has the code can then read them too.", null,
    partBoxes("Give", () => draft.settings_given, (parts) => { draft.settings_given = parts; save(); }), unapplied("settings_given"),
    draft.settings_given.length > 0 && !draft.watched_by && h("p", { className: "notice" }, "Nobody can read them yet. Make a code above and give it to the other firewall.")),
  part("Settings from another firewall", "This firewall asks every 30 seconds and takes changes over by itself. They replace the ones here. Networks, devices, rules and addresses always stay as they are.", null,
    !draft.other_firewalls.length ? h("p", { className: "soft" }, "First add that firewall above.") : [
      field("From", h("select", { ariaLabel: "Take settings from", onchange: (e) => { draft.settings_from = e.target.value ? { firewall: e.target.value, parts: (draft.settings_from || { parts: ["filter"] }).parts } : null; save(); } },
        h("option", { value: "" }, "None"), draft.other_firewalls.map((o) => h("option", { value: o.name, selected: Boolean(draft.settings_from) && draft.settings_from.firewall === o.name }, o.name)))),
      draft.settings_from && partBoxes("Take", () => (draft.settings_from || { parts: [] }).parts, (parts) => { draft.settings_from = parts.length ? { ...draft.settings_from, parts } : null; save(); }),
      unapplied("settings_from"), takenState()]),
];

const SHARED_PARTS = {
  filter: ["Ad blocking", "Lists, blocked apps and sites, allowed sites and safe search. Not the networks, and not the exceptions for single devices"], dns: ["Encrypted DNS", "Which company looks up the names"],
  names: ["Your own names", "Such as nas or cloud.home.lan. They replace all names of the firewall that takes them"], page: ["Page for blocked sites", "Whom to contact"],
};

// chosen reads the draft at that moment, for a box stays on the page while another one changes.
const partBoxes = (verb, chosen, change) => h("div", { className: "options" }, Object.entries(SHARED_PARTS).map(([name, [title, note]]) => h("label", { className: "check" },
  h("input", { type: "checkbox", ariaLabel: `${verb}: ${title}`, checked: chosen().includes(name), onchange: (e) => change(Object.keys(SHARED_PARTS).filter((part) => part === name ? e.target.checked : chosen().includes(part))) }),
  h("span", {}, title, h("br", {}), h("small", { className: "soft" }, note)))));

function takenState() {
  const from = active().settings_from, now = from && (others[from.firewall] || {}).settings;
  if (!from || !same(from, draft.settings_from)) return null;
  if (!now) return h("p", { className: "soft" }, "Asking…");
  return [now.problem && h("p", { className: "error" }, `Not everything can be taken over: ${now.problem}.`),
    h("p", { className: "soft" }, now.time ? `Last change taken over ${new Date(now.time * 1000).toLocaleString()}. See History.` : now.problem ? "" : "Everything is the same as there.")];
}

// Where such a setting is, for a change here would not last.
const takenNote = (name) => active().settings_from && active().settings_from.parts.includes(name) && h("p", { className: "notice" }, name === "filter" ? "What is blocked comes" : "This comes", ` from the firewall ${active().settings_from.firewall}. Change it there, for a change here is undone within a minute. `, button("Other firewalls", () => go("Other firewalls"), "plain"));
