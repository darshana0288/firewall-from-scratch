"use strict";
/* Intrusion protection: looks into the traffic for known attacks and malware. */

const THREATS = {
  malware: ["Malware", "Devices that talk to viruses, spyware, botnets or hidden miners"], attacks: ["Attacks", "Tries to break into devices and servers through known holes"],
  phishing: ["Phishing", "Pages that imitate others to steal passwords"], addresses: ["Known bad addresses", "Networks of criminals and machines that attacked others lately"],
};
let threats = { status: { state: "off" }, events: [] };

function intrusionState() {
  const { state, rules, updated, problem } = threats.status;
  const text = { on: "Watching", loading: "Loading the rules. This takes up to two minutes, and traffic passes meanwhile", starting: "Getting the rules", stopped: "Stopped", off: "Starting" }[state] || state;
  return [h("span", { className: state === "on" ? "allow" : state === "stopped" ? "deny" : "" }, text), h("br", {}), h("small", {}, updated ? `${rules.toLocaleString()} rules, from ${new Date(updated * 1000).toLocaleString()}` : "The rules come from Emerging Threats, once a day"), problem && h("p", { className: "error" }, problem)];
}

function intrusionPage() {
  const now = draft.intrusion, used = active().intrusion, about = "Compares the traffic of your networks with a public list of known attacks and malware (Suricata with the free rules of Emerging Threats). It sees who talks to whom and what is not encrypted.";
  const found = searched(threats.events, "Threats", (e) => [e.name, e.category, nameOf(e.device), e.device, e.other]);
  return [
    h("div", { className: "head" }, h("h1", {}, "Intrusion prevention")),
    part("Protection", about, null,
      threats.memory && threats.memory < 1900 && h("p", { className: "notice" }, `This needs about 1 GB of free memory, and the firewall has ${(threats.memory / 1024).toFixed(1)} GB in all. Give it 2 GB or more first. If memory runs out, this protection stops and everything else goes on.`),
      now ? simpleTable(["Networks", "Looks for", "What happens", "Status", ""], [[now.networks.map(networkName).join(", "), (now.groups || Object.keys(THREATS)).map((key) => THREATS[key][0]).join(", "), now.block ? "Serious threats are blocked" : "You are told, nothing is blocked",
        same(now, used) ? intrusionState() : unapplied("intrusion"),
        [button("Change", editIntrusion, "plain", { ariaLabel: "Change intrusion protection" }), button("Turn off", () => { draft.intrusion = null; save(); }, "plain danger", { ariaLabel: "Turn off intrusion protection" })]]])
        : h("div", {}, button("Set up", editIntrusion, "", { ariaLabel: "Set up intrusion protection" }))),
    used && part("What was found", "The same thing between the same two machines is one line. Kept for 30 days.", null,
      threats.events.length > 0 && h("div", { className: "filters reading" }, field("Search", deviceSearch("Threats", "Threat, device, address…"))),
      simpleTable(["Last time", "Threat", "Device", "Other side", "Times", "Result", ""], found.slice(0, 200).map((e) => [new Date(e.last * 1000).toLocaleString(),
        [e.name, h("br", {}), h("small", {}, `${{ 1: "Serious", 2: "Medium" }[e.severity] || "Low"}${e.category ? `, ${e.category}` : ""}`)], shownDevice(e.device), [e.other, h("br", {}), h("small", {}, `${e.outgoing ? "to" : "from there, to"} port ${e.port || "?"} ${e.protocol}`)], e.times.toLocaleString(),
        h("span", { className: e.action === "blocked" ? "deny" : "soft" }, e.action === "blocked" ? "Blocked" : "Only seen"),
        canChange() && !ignored(e.sid) && button("Ignore", () => ignoreThreat(e), "plain", { ariaLabel: `Ignore ${e.name}` })]), threats.events.length ? "Nothing matches." : "Nothing yet. That is good news.")),
    now && (now.ignore || []).length > 0 && part("Ignored", "Rules that you turned off, for example because they were wrong.", null,
      simpleTable(["Threat", ""], now.ignore.map((rule) => [[rule.name, " ", h("small", {}, `rule ${rule.sid}`)], button("Use again", () => { draft.intrusion.ignore = draft.intrusion.ignore.filter((other) => other.sid !== rule.sid); save(); }, "plain", { ariaLabel: `Use ${rule.name} again` })]))),
  ];
}

const ignored = (sid) => !draft.intrusion || (draft.intrusion.ignore || []).some((rule) => rule.sid === sid);

function ignoreThreat(event) {
  if (ignored(event.sid)) return;
  draft.intrusion.ignore = [...(draft.intrusion.ignore || []), { sid: event.sid, name: event.name }];
  save();
}

function editIntrusion() {
  const old = draft.intrusion || { networks: tellable().filter((name) => draft.interfaces[name] !== "MGMT"), block: false, groups: Object.keys(THREATS), ignore: [] };
  const names = [...new Set([...tellable(), ...old.networks])];
  dialog("Intrusion protection", (close) => form([
    boxes("networks", names, old.networks, "Networks", "The traffic between them and all others is checked"),
    h("fieldset", {}, h("legend", {}, "What to look for"), Object.entries(THREATS).map(([key, [title, text]]) => h("label", { className: "check" }, h("input", { type: "checkbox", name: "groups", value: key, checked: (old.groups || []).includes(key) }), h("span", {}, title, h("br", {}), h("small", { className: "soft" }, text))))),
    field("When it finds something", h("select", { name: "block" }, h("option", { value: "", selected: !old.block }, "Only tell me"), h("option", { value: "1", selected: old.block }, "Block serious threats, tell me about the rest")), "Start with “Only tell me” for a week. Rules can be wrong, and you can ignore single ones"),
  ], "Save to draft", async (data) => {
    const before = clone(draft);
    draft.intrusion = { ...old, networks: data.getAll("networks"), groups: data.getAll("groups"), block: Boolean(data.get("block")) };
    try { await call("/api/preview", { config: draft }); } catch (error) { draft = before; throw error; }
    close();
    save();
  }, close));
}
