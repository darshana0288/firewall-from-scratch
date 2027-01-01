"use strict";
/* New versions of the firewall and of the system under it, and the power button of the whole machine. */

let updates = null, askedServers = false;

/* ---------- power ---------- */

function powerButton() {
  return h("button", { type: "button", className: "power", ariaLabel: "Restart or shut down", title: "Restart or shut down", onclick: askPower }, icon("Power"));
}

function askPower() {
  dialog("Restart or shut down?", (close) => {
    const problem = h("p", { className: "error", role: "alert" });
    const choose = (what) => async (event) => {
      const all = event.currentTarget.parentElement.querySelectorAll("button");
      all.forEach((one) => { one.disabled = true; });
      try { await call("/api/power", { what }); close(); leavePage(what); } catch (error) { problem.textContent = error.message; all.forEach((one) => { one.disabled = false; }); }
    };
    return h("div", { className: "stack" },
      h("p", {}, "This is for the whole machine: the operating system and all parts of the firewall."),
      h("p", {}, h("strong", {}, "Restart"), " takes a minute or two. ", active().pair ? "The second firewall takes over meanwhile." : "Meanwhile, the networks behind the firewall have no internet."),
      h("p", {}, h("strong", {}, "Shut down"), " turns the machine off. This page cannot turn it on again: somebody must press its power button, or start the virtual machine."),
      isChanged() && h("p", { className: "notice" }, "You have changes that are not applied yet. They stay in this browser window only."),
      problem, h("div", { className: "actions" }, button("Cancel", close), button("Shut down", choose("poweroff"), "danger"), button("Restart", choose("reboot"), "main")));
  });
}

async function leavePage(what) {
  session = null;
  const off = what === "poweroff";
  gate(off ? "The firewall shuts down" : "The firewall restarts", h("p", {}, off ? "The machine is off in a few moments. After somebody starts it again, open this page again." : "This page comes back by itself in a minute or two. Then sign in again."),
    off && button("Open the page again", start));
  if (off) return;
  const answers = async () => { try { return (await fetch("/api/session", { signal: AbortSignal.timeout(4000) })).ok; } catch { return false; } };
  const began = Date.now();
  let gone = false;
  while (!session) {
    await new Promise((done) => setTimeout(done, 3000));
    const there = await answers();
    gone = gone || !there;
    if (there && (gone || Date.now() - began > 120000)) return start();
  }
}

/* ---------- updates ---------- */

const UPDATE_KINDS = { check: "Looking for updates", system: "Installing the updates of the system", firewall: "Installing the new version of the firewall" };
const mayUpdate = () => session.role === "Admin" && !live.pending && !updates.running;

async function beginUpdate(what, sha256) {
  const answer = await call("/api/updates", { what, sha256 });
  if (answer.needs === "admin") return unlockAdmin("A new version can change everything on this machine. To go on, prove again that it is you.", () => beginUpdate(what, sha256).catch((error) => toast(error.message)));
  updates = { ...updates, running: { what }, result: null };
  render();
}

async function bringFile(field) {
  const [file] = field.files, problem = document.getElementById("update-error");
  problem.textContent = "";
  if (!file) return;
  if (file.size > 16 * 1024 * 1024) { problem.textContent = "This file is too large to be a version of the firewall."; return; }
  const text = await new Promise((done) => { const reader = new FileReader(); reader.onload = () => done(reader.result.split(",")[1] || ""); reader.readAsDataURL(file); });
  const send = async () => {
    try {
      const answer = await call("/api/updates/file", { file: text }, false, 120000);
      if (answer.needs === "admin") return unlockAdmin("A new version can change everything on this machine. To go on, prove again that it is you.", send);
      field.value = "";
      updates = { ...updates, staged: answer };
      render();
    } catch (error) { field.value = ""; document.getElementById("update-error").textContent = error.message[0].toUpperCase() + error.message.slice(1); }
  };
  await send();
}

function installVersion(staged) {
  dialog(`Install version ${staged.version}?`, (close) => form([
    h("p", {}, "It takes a few minutes. The rules stay active meanwhile. Settings, users and history stay, and everyone must sign in again."),
    h("p", {}, `If the new version does not work here, version ${updates.version} comes back by itself. You can also go back later, on the page History.`),
  ], "Install", async () => { await beginUpdate("firewall", staged.sha256); close(); }, close));
}

function installSystem() {
  const count = updates.packages.length;
  dialog(`Install ${count === 1 ? "1 update" : `${count} updates`}?`, (close) => form([
    h("p", {}, "It can take from a minute to half an hour. The firewall goes on, but some parts can stop for a moment. Nothing is removed, and settings files that you changed stay."),
    h("p", {}, "There is no way back to the older packages. Restart the machine afterwards, at a time when a short interruption is fine."),
  ], "Install", async () => { await beginUpdate("system"); close(); }, close));
}

const updateState = (kind) => {
  const { running, result } = updates;
  if (running && (running.what === kind || kind === "system" && running.what === "check")) return h("p", { className: "notice", role: "status" }, `${UPDATE_KINDS[running.what]}…${running.what === "check" ? "" : " Do not switch the machine off."}`);
  if (result && (result.what === kind || kind === "system" && result.what === "check")) return h("p", { className: result.ok ? "allow" : "error", role: "status" }, `${result.ok ? `${result.text}.` : `That did not work: ${result.text}`} (${new Date(result.time * 1000).toLocaleString()})`);
  return null;
};

function updatesPage() {
  if (!updates) return [h("h1", {}, "Updates"), h("p", { className: "soft" }, "Asking the firewall…")];
  const { packages, staged } = updates, offer = updates.offer && !updates.running && updates.offer.version !== staged?.version ? updates.offer : null, secure = packages.filter((p) => p.security).length, admin = session.role === "Admin";
  return [
    h("h1", {}, "Updates"),
    updates.restart && !updates.running && part("Restart needed", "Some of what was updated is in use only after a restart of the machine.", admin && button("Restart", askPower, "main")),
    part("The firewall itself", `Version ${updates.version} is in use.`, null,
      updateState("firewall"),
      offer && h("div", { className: "stack" }, h("p", {}, "Version ", h("strong", {}, offer.version), " is there. The firewall fetches it from the project on GitHub."),
        mayUpdate() && h("div", {}, button(`Install version ${offer.version}`, () => installVersion(offer), "main"))),
      !offer && !staged && !updates.running && updates.checked && h("p", { className: "soft" }, updates.offer_problem ? `Could not look for a new version on GitHub: ${updates.offer_problem}` : "There is no newer version on GitHub."),
      staged && h("div", { className: "stack" }, h("p", {}, `Version `, h("strong", {}, staged.version), " is ready to install."), h("p", { className: "soft" }, `SHA-256 ${staged.sha256}`),
        mayUpdate() && h("div", {}, button(`Install version ${staged.version}`, () => installVersion(staged), "main"))),
      mayUpdate() && field(staged ? "Or choose another file" : "Or bring the file of a new version", h("input", { type: "file", accept: ".gz,.deb", ariaLabel: "File of a new version", onchange: (e) => bringFile(e.target) }), "The same file as for a new machine: fwcore-VERSION.tar.gz. Take it only from the place where you got this firewall"),
      h("p", { className: "error", id: "update-error", role: "alert" }),
      h("p", { className: "soft" }, "The firewall looks for new versions when you open this page, at most once a day. ", button("Go back to an older version", () => goTo("History", "Older versions of the firewall"), "plain reading"))),
    part("The operating system", `${updates.system}, and the programs that the firewall uses. ${updates.checked ? `Last looked ${new Date(updates.checked * 1000).toLocaleString()}.` : "Nobody has looked for updates yet."}`,
      h("div", { className: "both" }, mayUpdate() && button("Look again", () => beginUpdate("check").catch((error) => toast(error.message)), "", { ariaLabel: "Look for updates of the firewall and the system again" }), mayUpdate() && packages.length > 0 && button("Install all", installSystem, "main")),
      updateState("system"),
      !packages.length ? updates.checked && !updates.running && h("p", {}, "Everything is up to date.") : [
        h("p", {}, `${packages.length === 1 ? "1 update" : `${packages.length} updates`}${secure ? `, ${secure} for security` : ""}.`),
        h("details", {}, h("summary", {}, "Show them"), h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Package", "Now", "New", ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, packages.map((p) => h("tr", {}, h("td", {}, p.name), h("td", {}, p.old || "Not there"), h("td", {}, p.new), h("td", {}, p.security ? "Security" : "")))))))]),
  ];
}

async function fetchUpdates(background) {
  updates = await call("/api/updates", undefined, background).catch(() => updates);
  const old = updates && (!updates.checked || Date.now() / 1000 - updates.checked > 24 * 3600);
  if (!old || askedServers || !mayUpdate()) return;
  askedServers = true;  // once, when somebody opens the page
  await call("/api/updates", { what: "check" }, background).then(() => { updates.running = { what: "check" }; }).catch(() => {});
}
