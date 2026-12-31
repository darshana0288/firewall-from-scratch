"use strict";
/* Light or dark, and the colors of the terminal. This is loaded first, so the page never flashes in the other look.
   Each browser remembers its own choice. */

const LOOKS = { light: "Light", dark: "Dark", system: "System" };
const TERMINAL_SETS = {
  "Green and white": { back: "#000000", text: "#f2f2f2", command: "#33ff66" },
  "All green": { back: "#000000", text: "#33ff66", command: "#33ff66" },
  "Windows CMD": { back: "#0c0c0c", text: "#cccccc", command: "#ffffff" },
  "PowerShell": { back: "#012456", text: "#eeedf0", command: "#ffff66" },
  "Amber": { back: "#1a0f00", text: "#ffb000", command: "#ffd270" },
  "Paper": { back: "#ffffff", text: "#212327", command: "#0057cc" },
};
const remembered = (key) => { try { return JSON.parse(localStorage.getItem(key)); } catch { return null; } };
const remember = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* a private window forgets it */ } };

const systemDark = matchMedia("(prefers-color-scheme: dark)");
let look = Object.hasOwn(LOOKS, remembered("look")) ? remembered("look") : "light";
function showLook() { document.documentElement.dataset.look = look === "system" ? (systemDark.matches ? "dark" : "light") : look; }
systemDark.addEventListener("change", showLook);

const isColor = (value) => typeof value === "string" && /^#[0-9a-f]{6}$/i.test(value);
const brightness = (color) => [1, 3, 5].map((at) => parseInt(color.slice(at, at + 2), 16) / 255).map((c) => c <= .04045 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4).reduce((sum, c, n) => sum + c * [.2126, .7152, .0722][n], 0);
const contrast = (a, b) => { const [dim, bright] = [brightness(a), brightness(b)].sort((x, y) => x - y); return (bright + .05) / (dim + .05); };

let terminalColors = { ...TERMINAL_SETS["Green and white"] };
for (const [part, color] of Object.entries(remembered("terminal") || {})) if (part in terminalColors && isColor(color)) terminalColors[part] = color;
function showTerminalColors() {
  for (const [part, color] of Object.entries(terminalColors)) document.documentElement.style.setProperty(`--terminal-${part}`, color);
  document.documentElement.style.setProperty("--terminal-problem", brightness(terminalColors.back) < .2 ? "#ff8a80" : "#b3261e");
}

// Another tab of this browser follows at once.
addEventListener("storage", ({ key }) => {
  if (key === "look" && Object.hasOwn(LOOKS, remembered("look"))) { look = remembered("look"); showLook(); }
  if (key === "terminal") { const now = remembered("terminal") || {}; for (const part in terminalColors) if (isColor(now[part])) terminalColors[part] = now[part]; showTerminalColors(); }
});
showLook();
showTerminalColors();

/* ---------- the menu at the top right ---------- */

const HALVES = { light: "M12 4a8 8 0 0 0 0 16z", dark: "M12 4a8 8 0 0 1 0 16z", system: "M6.35 17.65A8 8 0 0 1 17.65 6.35z" };
function lookSign(name) {
  const [svg, ring, half] = ["svg", "circle", "path"].map((tag) => document.createElementNS("http://www.w3.org/2000/svg", tag));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const [key, value] of [["cx", 12], ["cy", 12], ["r", 8]]) ring.setAttribute(key, value);
  half.setAttribute("d", HALVES[name]);
  svg.append(ring, half);
  return svg;
}

function lookButton() {
  return h("button", { type: "button", className: "look", ariaLabel: "Light or dark", title: "Light or dark", ariaHasPopup: "menu", onclick: (e) => openLooks(e.currentTarget) }, lookSign("dark"));
}

function openLooks(from) {
  const open = document.querySelector(".looks");
  if (open) return open.leave();
  const place = from.getBoundingClientRect();
  const items = Object.entries(LOOKS).map(([name, title]) => h("button", { type: "button", role: "menuitemradio", ariaChecked: String(name === look), onclick: () => { look = name; remember("look", look); showLook(); menu.leave(); } }, lookSign(name), title));
  const menu = h("div", { className: "looks", role: "menu", ariaLabel: "Light or dark" }, items);
  const outside = (e) => { if (!menu.contains(e.target) && !e.target.closest(".look")) menu.leave(false); };
  menu.leave = (back = true) => { menu.remove(); document.removeEventListener("pointerdown", outside); removeEventListener("resize", menu.leave); if (back) { const again = document.querySelector(".look"); if (again) again.focus(); } };
  menu.addEventListener("keydown", (e) => {
    const at = items.indexOf(document.activeElement), to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: items.length - 1 }[e.key];
    if (to !== undefined) { e.preventDefault(); items.at(to % items.length).focus(); }
    if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); menu.leave(); }
  });
  menu.style.top = `${place.bottom + 6}px`;
  menu.style.right = `${Math.max(8, document.documentElement.clientWidth - place.right)}px`;
  document.body.append(menu);
  document.addEventListener("pointerdown", outside);
  addEventListener("resize", menu.leave);
  items[Object.keys(LOOKS).indexOf(look)].focus();
}

/* ---------- the colors of the terminal ---------- */

function terminalColorPart() {
  const hard = h("p", { className: "notice", hidden: true }, "These colors are too close to each other to read well.");
  const pickers = Object.entries({ back: "Background", text: "Text", command: "Commands" }).map(([part, title]) => h("label", {}, h("input", { type: "color", name: part, value: terminalColors[part], oninput: (e) => use({ [part]: e.target.value }) }), title));
  const sets = Object.entries(TERMINAL_SETS).map(([title, colors]) => {
    const sample = h("span", { ariaHidden: "true" }, "> ", h("i", {}, "ok"));
    Object.assign(sample.style, { background: colors.back, color: colors.command });
    sample.firstElementChild.style.color = colors.text;
    return h("button", { type: "button", onclick: () => use(colors) }, sample, title);
  });
  const tell = () => {
    for (const label of pickers) label.firstElementChild.value = terminalColors[label.firstElementChild.name];
    sets.forEach((set, n) => { set.ariaPressed = String(Object.entries(Object.values(TERMINAL_SETS)[n]).every(([part, color]) => terminalColors[part] === color)); });
    hard.hidden = Math.min(contrast(terminalColors.back, terminalColors.text), contrast(terminalColors.back, terminalColors.command)) >= 3;
  };
  const use = (colors) => { terminalColors = { ...terminalColors, ...colors }; remember("terminal", terminalColors); showTerminalColors(); tell(); };
  tell();
  return h("details", { className: "colors" }, h("summary", {}, "Colors"), h("div", { className: "stack" }, h("div", { className: "sets" }, sets), h("div", { className: "pickers" }, pickers), hard, h("p", { className: "hint" }, "This browser remembers them.")));
}
