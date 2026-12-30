"use strict";
/* Pictures of devices, drawn for this page, and how the page finds out what a device is.
   The signs of Apple, Android and Linux are the shapes from simple-icons.org (CC0). They belong to their owners and only say what a device runs. */

const SIGNS = {
  windows: "M2 2h9.4v9.4H2zM12.6 2H22v9.4h-9.4zM2 12.6h9.4V22H2zM12.6 12.6H22V22h-9.4z",
  apple: "M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701",
  android: "M18.4395 5.5586c-.675 1.1664-1.352 2.3318-2.0274 3.498-.0366-.0155-.0742-.0286-.1113-.043-1.8249-.6957-3.484-.8-4.42-.787-1.8551.0185-3.3544.4643-4.2597.8203-.084-.1494-1.7526-3.021-2.0215-3.4864a1.1451 1.1451 0 0 0-.1406-.1914c-.3312-.364-.9054-.4859-1.379-.203-.475.282-.7136.9361-.3886 1.5019 1.9466 3.3696-.0966-.2158 1.9473 3.3593.0172.031-.4946.2642-1.3926 1.0177C2.8987 12.176.452 14.772 0 18.9902h24c-.119-1.1108-.3686-2.099-.7461-3.0683-.7438-1.9118-1.8435-3.2928-2.7402-4.1836a12.1048 12.1048 0 0 0-2.1309-1.6875c.6594-1.122 1.312-2.2559 1.9649-3.3848.2077-.3615.1886-.7956-.0079-1.1191a1.1001 1.1001 0 0 0-.8515-.5332c-.5225-.0536-.9392.3128-1.0488.5449zm-.0391 8.461c.3944.5926.324 1.3306-.1563 1.6503-.4799.3197-1.188.0985-1.582-.4941-.3944-.5927-.324-1.3307.1563-1.6504.4727-.315 1.1812-.1086 1.582.4941zM7.207 13.5273c.4803.3197.5506 1.0577.1563 1.6504-.394.5926-1.1038.8138-1.584.4941-.48-.3197-.5503-1.0577-.1563-1.6504.4008-.6021 1.1087-.8106 1.584-.4941z",
  linux: "M12.504 0c-.155 0-.315.008-.48.021-4.226.333-3.105 4.807-3.17 6.298-.076 1.092-.3 1.953-1.05 3.02-.885 1.051-2.127 2.75-2.716 4.521-.278.832-.41 1.684-.287 2.489a.424.424 0 00-.11.135c-.26.268-.45.6-.663.839-.199.199-.485.267-.797.4-.313.136-.658.269-.864.68-.09.189-.136.394-.132.602 0 .199.027.4.055.536.058.399.116.728.04.97-.249.68-.28 1.145-.106 1.484.174.334.535.47.94.601.81.2 1.91.135 2.774.6.926.466 1.866.67 2.616.47.526-.116.97-.464 1.208-.946.587-.003 1.23-.269 2.26-.334.699-.058 1.574.267 2.577.2.025.134.063.198.114.333l.003.003c.391.778 1.113 1.132 1.884 1.071.771-.06 1.592-.536 2.257-1.306.631-.765 1.683-1.084 2.378-1.503.348-.199.629-.469.649-.853.023-.4-.2-.811-.714-1.376v-.097l-.003-.003c-.17-.2-.25-.535-.338-.926-.085-.401-.182-.786-.492-1.046h-.003c-.059-.054-.123-.067-.188-.135a.357.357 0 00-.19-.064c.431-1.278.264-2.55-.173-3.694-.533-1.41-1.465-2.638-2.175-3.483-.796-1.005-1.576-1.957-1.56-3.368.026-2.152.236-6.133-3.544-6.139zm.529 3.405h.013c.213 0 .396.062.584.198.19.135.33.332.438.533.105.259.158.459.166.724 0-.02.006-.04.006-.06v.105a.086.086 0 01-.004-.021l-.004-.024a1.807 1.807 0 01-.15.706.953.953 0 01-.213.335.71.71 0 00-.088-.042c-.104-.045-.198-.064-.284-.133a1.312 1.312 0 00-.22-.066c.05-.06.146-.133.183-.198.053-.128.082-.264.088-.402v-.02a1.21 1.21 0 00-.061-.4c-.045-.134-.101-.2-.183-.333-.084-.066-.167-.132-.267-.132h-.016c-.093 0-.176.03-.262.132a.8.8 0 00-.205.334 1.18 1.18 0 00-.09.4v.019c.002.089.008.179.02.267-.193-.067-.438-.135-.607-.202a1.635 1.635 0 01-.018-.2v-.02a1.772 1.772 0 01.15-.768c.082-.22.232-.406.43-.533a.985.985 0 01.594-.2zm-2.962.059h.036c.142 0 .27.048.399.135.146.129.264.288.344.465.09.199.14.4.153.667v.004c.007.134.006.2-.002.266v.08c-.03.007-.056.018-.083.024-.152.055-.274.135-.393.2.012-.09.013-.18.003-.267v-.015c-.012-.133-.04-.2-.082-.333a.613.613 0 00-.166-.267.248.248 0 00-.183-.064h-.021c-.071.006-.13.04-.186.132a.552.552 0 00-.12.27.944.944 0 00-.023.33v.015c.012.135.037.2.08.334.046.134.098.2.166.268.01.009.02.018.034.024-.07.057-.117.07-.176.136a.304.304 0 01-.131.068 2.62 2.62 0 01-.275-.402 1.772 1.772 0 01-.155-.667 1.759 1.759 0 01.08-.668 1.43 1.43 0 01.283-.535c.128-.133.26-.2.418-.2zm1.37 1.706c.332 0 .733.065 1.216.399.293.2.523.269 1.052.468h.003c.255.136.405.266.478.399v-.131a.571.571 0 01.016.47c-.123.31-.516.643-1.063.842v.002c-.268.135-.501.333-.775.465-.276.135-.588.292-1.012.267a1.139 1.139 0 01-.448-.067 3.566 3.566 0 01-.322-.198c-.195-.135-.363-.332-.612-.465v-.005h-.005c-.4-.246-.616-.512-.686-.71-.07-.268-.005-.47.193-.6.224-.135.38-.271.483-.336.104-.074.143-.102.176-.131h.002v-.003c.169-.202.436-.47.839-.601.139-.036.294-.065.466-.065zm2.8 2.142c.358 1.417 1.196 3.475 1.735 4.473.286.534.855 1.659 1.102 3.024.156-.005.33.018.513.064.646-1.671-.546-3.467-1.089-3.966-.22-.2-.232-.335-.123-.335.59.534 1.365 1.572 1.646 2.757.13.535.16 1.104.021 1.67.067.028.135.06.205.067 1.032.534 1.413.938 1.23 1.537v-.043c-.06-.003-.12 0-.18 0h-.016c.151-.467-.182-.825-1.065-1.224-.915-.4-1.646-.336-1.77.465-.008.043-.013.066-.018.135-.068.023-.139.053-.209.064-.43.268-.662.669-.793 1.187-.13.533-.17 1.156-.205 1.869v.003c-.02.334-.17.838-.319 1.35-1.5 1.072-3.58 1.538-5.348.334a2.645 2.645 0 00-.402-.533 1.45 1.45 0 00-.275-.333c.182 0 .338-.03.465-.067a.615.615 0 00.314-.334c.108-.267 0-.697-.345-1.163-.345-.467-.931-.995-1.788-1.521-.63-.4-.986-.87-1.15-1.396-.165-.534-.143-1.085-.015-1.645.245-1.07.873-2.11 1.274-2.763.107-.065.037.135-.408.974-.396.751-1.14 2.497-.122 3.854a8.123 8.123 0 01.647-2.876c.564-1.278 1.743-3.504 1.836-5.268.048.036.217.135.289.202.218.133.38.333.59.465.21.201.477.335.876.335.039.003.075.006.11.006.412 0 .73-.134.997-.268.29-.134.52-.334.74-.4h.005c.467-.135.835-.402 1.044-.7zm2.185 8.958c.037.6.343 1.245.882 1.377.588.134 1.434-.333 1.791-.765l.211-.01c.315-.007.577.01.847.268l.003.003c.208.199.305.53.391.876.085.4.154.78.409 1.066.486.527.645.906.636 1.14l.003-.007v.018l-.003-.012c-.015.262-.185.396-.498.595-.63.401-1.746.712-2.457 1.57-.618.737-1.37 1.14-2.036 1.191-.664.053-1.237-.2-1.574-.898l-.005-.003c-.21-.4-.12-1.025.056-1.69.176-.668.428-1.344.463-1.897.037-.714.076-1.335.195-1.814.12-.465.308-.797.641-.984l.045-.022zm-10.814.049h.01c.053 0 .105.005.157.014.376.055.706.333 1.023.752l.91 1.664.003.003c.243.533.754 1.064 1.189 1.637.434.598.77 1.131.729 1.57v.006c-.057.744-.48 1.148-1.125 1.294-.645.135-1.52.002-2.395-.464-.968-.536-2.118-.469-2.857-.602-.369-.066-.61-.2-.723-.4-.11-.2-.113-.602.123-1.23v-.004l.002-.003c.117-.334.03-.752-.027-1.118-.055-.401-.083-.71.043-.94.16-.334.396-.4.69-.533.294-.135.64-.202.915-.47h.002v-.002c.256-.268.445-.601.668-.838.19-.201.38-.336.663-.336zm7.159-9.074c-.435.201-.945.535-1.488.535-.542 0-.97-.267-1.28-.466-.154-.134-.28-.268-.373-.335-.164-.134-.144-.333-.074-.333.109.016.129.134.199.2.096.066.215.2.36.333.292.2.68.467 1.167.467.485 0 1.053-.267 1.398-.466.195-.135.445-.334.648-.467.156-.136.149-.267.279-.267.128.016.034.134-.147.332a8.097 8.097 0 01-.69.468zm-1.082-1.583V5.64c-.006-.02.013-.042.029-.05.074-.043.18-.027.26.004.063 0 .16.067.15.135-.006.049-.085.066-.135.066-.055 0-.092-.043-.141-.068-.052-.018-.146-.008-.163-.065zm-.551 0c-.02.058-.113.049-.166.066-.047.025-.086.068-.14.068-.05 0-.13-.02-.136-.068-.01-.066.088-.133.15-.133.08-.031.184-.047.259-.005.019.009.036.03.03.05v.02h.003z",
  play: "M7 4.5v15l12.5-7.5z",
};
const DARK = "#2b3440", LIGHT = "#e8edf3", EDGE = "#b4bfcb", GREEN = "#2ec27e";

const box = (x, y, width, height, rx, fill, more = {}) => ["rect", { x, y, width, height, rx, fill, ...more }];
const shape = (d, fill, more = {}) => ["path", { d, fill, ...more }];
const dot = (cx, cy, r, fill, more = {}) => ["circle", { cx, cy, r, fill, ...more }];
const stroke = (d, color, width = 2) => ["path", { d, fill: "none", stroke: color, "stroke-width": width, "stroke-linecap": "round", "stroke-linejoin": "round" }];
const edged = { stroke: EDGE, "stroke-width": 1.2 };
const sign = (name, x, y, size, fill = "#fff") => name ? [["path", { d: SIGNS[name], fill, transform: `translate(${x - size / 2} ${y - size / 2}) scale(${size / 24})` }]] : [];
// A lighter corner, so that a screen looks like glass.
const glass = (x, y, w, height) => shape(`M${x} ${y}h${w}l${-w * .55} ${height}H${x}z`, "#fff", { opacity: .13 });

const monitor = (screen, mark) => [shape("M20 38h12l2 9H18z", "#c5ced8"), box(13, 46, 26, 3, 1.5, "#aeb9c5"), box(4, 10, 44, 30, 3.5, DARK), box(6.5, 12.5, 39, 25, 1.5, screen), glass(6.5, 12.5, 39, 25), ...sign(mark, 26, 25, 15),
  box(50, 15, 11, 34, 2.5, LIGHT, edged), box(52.5, 19, 6, 1.8, .9, EDGE), box(52.5, 22.5, 6, 1.8, .9, EDGE), dot(55.5, 44, 1.6, GREEN)];
const laptop = (screen, mark, body = DARK, base = "#c5ced8") => [box(10, 11, 44, 31, 3.5, body), box(12.5, 13.5, 39, 26, 1.5, screen), glass(12.5, 13.5, 39, 26), ...sign(mark, 32, 26.5, 15), shape("M4 43h56v1.5a5 5 0 0 1-5 4.5H9a5 5 0 0 1-5-4.5z", base), shape("M26 43h12a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2z", "#97a4b2")];
const phone = (screen, mark, notch) => [box(18, 4, 28, 56, 6.5, DARK), box(20.2, 6.2, 23.6, 51.6, 4.6, screen), glass(20.2, 6.2, 23.6, 51.6), notch ? box(27.5, 8.4, 9, 2.8, 1.4, DARK) : dot(32, 9.6, 1.5, DARK), ...sign(mark, 32, 31, 14), box(27, 54, 10, 1.4, .7, "#fff", { opacity: .8 })];
const tablet = (screen, mark) => [box(5, 11, 54, 41, 5, DARK), box(8, 14, 48, 35, 2.5, screen), glass(8, 14, 48, 35), ...sign(mark, 32, 31.5, 16)];
const rack = (rows) => rows.flatMap(([y, light]) => [box(8, y, 48, 13, 2.5, LIGHT, edged), dot(14, y + 6.5, 1.7, light), dot(19.5, y + 6.5, 1.7, "#9fb0c2"), box(32, y + 4, 19, 1.8, .9, EDGE), box(32, y + 7.4, 19, 1.8, .9, EDGE)]);

// kind: [what to call it, the picture]
const DEVICES = {
  "windows-pc": ["Windows PC", () => monitor("#0f7ad8", "windows")],
  "windows-laptop": ["Windows laptop", () => laptop("#0f7ad8", "windows")],
  mac: ["Mac", () => [shape("M25 42h14l1.5 9h-17z", "#c5ced8"), box(19, 50, 26, 2.6, 1.3, "#aeb9c5"), box(6, 7, 52, 37, 3.5, LIGHT, edged), shape("M9.5 7h45A3.5 3.5 0 0 1 58 10.5V37H6V10.5A3.5 3.5 0 0 1 9.5 7z", DARK), box(8.3, 9.3, 47.4, 25.6, 1.4, "#6b5ce7"), glass(8.3, 9.3, 47.4, 25.6), ...sign("apple", 32, 21.6, 15)]],
  macbook: ["MacBook", () => laptop("#6b5ce7", "apple", DARK, "#d5dbe2")],
  apple: ["Apple device", () => [box(8, 8, 48, 48, 12, "#6b5ce7"), glass(8, 14, 48, 42), ...sign("apple", 32, 31, 26)]],
  "linux-pc": ["Linux computer", () => monitor("#e8823a", "linux")],
  laptop: ["Laptop", () => [...laptop("#3f8cff", null), stroke("M22 29l5-5 5 5 8-8", "#fff", 2.4)]],
  computer: ["Computer", () => [...monitor("#3f8cff", null), stroke("M16 27l5-5 5 5 9-8", "#fff", 2.4)]],
  iphone: ["iPhone", () => phone("#6b5ce7", "apple", true)],
  ipad: ["iPad", () => tablet("#6b5ce7", "apple")],
  android: ["Android phone", () => phone("#1f9d61", "android")],
  phone: ["Phone", () => [...phone("#17a2b8", null, true), box(24, 17, 6.6, 6.6, 2, "#fff", { opacity: .92 }), box(33.4, 17, 6.6, 6.6, 2, "#ffd25e"), box(24, 26.4, 6.6, 6.6, 2, "#ff8f6b"), box(33.4, 26.4, 6.6, 6.6, 2, "#fff", { opacity: .92 })]],
  tablet: ["Tablet", () => [...tablet("#17a2b8", null), box(15, 21, 8, 8, 2.4, "#fff", { opacity: .92 }), box(28, 21, 8, 8, 2.4, "#ffd25e"), box(41, 21, 8, 8, 2.4, "#ff8f6b"), box(15, 34, 34, 7, 2.4, "#fff", { opacity: .35 })]],
  watch: ["Watch", () => [shape("M23 4h18l2 14H21zM21 46h22l-2 14H23z", "#97a4b2"), box(15, 14, 34, 36, 10, DARK), box(18, 17, 28, 30, 7.5, "#101820"), dot(32, 32, 9.5, "none", { stroke: "#ff5c7a", "stroke-width": 3.2, "stroke-dasharray": "44 60", "stroke-linecap": "round" }), stroke("M32 27v5l3.5 2.5", "#fff", 2.2), box(49, 26, 2.6, 8, 1.3, "#97a4b2")]],
  tv: ["TV", () => [stroke("M20 50l-4 6M44 50l4 6", "#97a4b2", 3), box(3, 10, 58, 38, 3.5, DARK), box(5.4, 12.4, 53.2, 33.2, 1.6, "#e0457b"), glass(5.4, 12.4, 53.2, 33.2), ...sign("play", 32, 29, 20)]],
  console: ["Game console", () => [shape("M20 17h24c9 0 15 9 16 22 .5 7-3 11-7.5 11-5.5 0-7-8-12-8h-17c-5 0-6.5 8-12 8C7 50 3.5 46 4 39c1-13 7-22 16-22z", DARK), stroke("M20 25v10M15 30h10", "#fff", 3.4), dot(43, 25, 2.5, "#ffd25e"), dot(43, 35, 2.5, "#4fd18b"), dot(38, 30, 2.5, "#5aa2ff"), dot(48, 30, 2.5, "#ff6b6b")]],
  speaker: ["Speaker", () => [box(16, 6, 32, 52, 9, "#4a5666"), dot(32, 39, 11, DARK), dot(32, 39, 6.5, "#8fa0b2"), dot(32, 39, 2.6, DARK), dot(32, 18, 5, DARK), dot(32, 18, 2, "#8fa0b2"), stroke("M53 25c4 4 4 10 0 14M11 25c-4 4-4 10 0 14", "#3f8cff", 2.4)]],
  camera: ["Camera", () => [box(27, 44, 10, 9, 1, "#c5ced8"), box(18, 52, 28, 4, 2, "#aeb9c5"), box(10, 8, 44, 38, 14, LIGHT, edged), dot(32, 27, 13.5, DARK), dot(32, 27, 8, "#0f7ad8"), dot(32, 27, 3.6, "#0a2f57"), dot(28.6, 23.4, 2, "#fff", { opacity: .85 }), dot(48, 15, 1.7, "#ff5c5c")]],
  printer: ["Printer", () => [box(17, 7, 30, 18, 1.5, "#fff", edged), box(6, 21, 52, 25, 4.5, "#4a5666"), box(6, 21, 52, 9, 4.5, "#5d6b7d"), dot(50, 26, 1.8, GREEN), box(15, 36, 34, 21, 1.5, "#fff", edged), box(20, 41, 24, 2, 1, "#3f8cff"), box(20, 45.5, 24, 2, 1, EDGE), box(20, 50, 15, 2, 1, EDGE)]],
  "smart-home": ["Smart home device", () => [dot(32, 26, 20, "#ffd25e", { opacity: .28 }), shape("M32 9a16.5 16.5 0 0 1 9.5 30c-1.5 1.2-2.5 2.7-2.5 4.5v.5H25v-.5c0-1.8-1-3.3-2.5-4.5A16.5 16.5 0 0 1 32 9z", "#ffc53d"), shape("M26 20c1.5-3 4-4.5 7-4.8", "none", { stroke: "#fff", "stroke-width": 2.4, "stroke-linecap": "round" }), box(25, 45.5, 14, 3.6, 1.8, "#97a4b2"), box(26, 50.5, 12, 3.6, 1.8, "#7d8b9b"), box(29, 55, 6, 2.6, 1.3, "#5d6b7d")]],
  server: ["Server", () => rack([[8, GREEN], [25.5, GREEN], [43, "#ffc53d"]])],
  storage: ["Network storage", () => [box(8, 8, 48, 48, 5, "#4a5666"), ...[13, 23.5, 34, 44.5].flatMap((x) => [box(x, 14, 7.5, 29, 1.5, "#77879a"), box(x + 2.2, 18, 3.1, 8, 1.2, DARK)]), dot(16, 50, 1.7, GREEN), dot(22, 50, 1.7, "#3f8cff"), box(34, 49, 17, 2, 1, "#77879a")]],
  router: ["Router", () => [stroke("M15 34V13M49 34V13", "#7d8b9b", 3.4), stroke("M25 21c4-4 10-4 14 0M28.5 25.5c2-2 5-2 7 0", "#3f8cff", 2.6), box(6, 33, 52, 17, 5, LIGHT, edged), dot(15, 41.5, 1.9, GREEN), dot(22, 41.5, 1.9, GREEN), dot(29, 41.5, 1.9, "#3f8cff"), box(38, 40, 13, 3, 1.5, EDGE)]],
  switch: ["Network switch", () => [box(3, 21, 58, 23, 4, LIGHT, edged), ...[10, 18.5, 27, 35.5].flatMap((x) => [box(x, 27, 6.5, 6, 1, DARK), box(x, 35.5, 6.5, 3.5, 1, "#77879a"), box(x + 1.2, 24.2, 4, 1.4, .7, GREEN)]), dot(52, 32.5, 3.2, "#3f8cff")]],
  "access-point": ["Access point", () => [dot(32, 32, 24, LIGHT, edged), dot(32, 32, 17.5, "#fff"), dot(32, 32, 9.5, "none", { stroke: "#1c7dff", "stroke-width": 3 }), dot(32, 32, 9.5, "none", { stroke: "#1c7dff", "stroke-width": 7, opacity: .16 })]],
  "virtual-machine": ["Virtual machine", () => [box(17, 6, 41, 30, 3.5, "#c9d8ec"), box(5, 18, 45, 33, 3.5, DARK), box(7.5, 20.5, 40, 28, 1.5, "#12a5a0"), glass(7.5, 20.5, 40, 28), shape("M27.5 26l8.5 4.6v9L27.5 44 19 39.6v-9z", "#fff", { opacity: .95 }), stroke("M19.5 31l8 4.3 8-4.3M27.5 35.3V43.5", "#12a5a0", 1.7)]],
  other: ["Not known yet", () => [box(9, 9, 46, 46, 12, "#dfe6ee"), box(17, 20, 30, 18, 3, "#fff", edged), dot(23, 29, 2, "#97a4b2"), dot(29, 29, 2, "#97a4b2"), box(35, 28, 7, 2, 1, "#97a4b2"), stroke("M24 44h16M32 38v6", "#97a4b2", 2.4)]],
};
const kindName = (kind) => (DEVICES[kind] || DEVICES.other)[0];

function picture(kind, className = "device-art") {
  return drawn("svg", { viewBox: "0 0 64 64", class: className, "aria-hidden": "true" }, ...(DEVICES[kind] || DEVICES.other)[1]().map(([tag, props]) => drawn(tag, props)));
}

/* ---------- what a device is ---------- */

const KIND_WORDS = [
  ["iphone", /iphone/], ["ipad", /ipad/], ["watch", /\bwatch|-watch/], ["macbook", /macbook/], ["tv", /apple-?tv|\btv\b|-tv|tv-|webos|roku|fire-?tv|chromecast|shield|bravia|vizio|hisense|\btcl\b/], ["mac", /imac|mac-?mini|mac-?studio|mac-?pro/],
  ["console", /xbox|playstation|\bps[45]\b|nintendo|steam-?deck/], ["camera", /camera|\bcam\b|-cam\b|hikvision|dahua|reolink|\bring\b|wyze|arlo|amcrest|doorbell/], ["printer", /printer|canon|epson|brother|\bhp[0-9a-f]{6}|laserjet|officejet|deskjet/],
  ["speaker", /sonos|\becho\b|homepod|google-?home|\bbose\b|soundbar/], ["storage", /\bnas\b|synology|qnap|truenas|diskstation/], ["access-point", /access-?point|\bap\b|u6-|u7-|uap/], ["switch", /\bswitch\b|\busw/],
  ["smart-home", /espressif|\besp[-_0-9]|tuya|shelly|sonoff|philips|\bhue\b|\bwiz\b|kasa|tapo|\bnest\b|ecobee|signify|washer|refrigerator|\biot\b|thermostat|\bplug\b|\bbulb\b/],
  ["tablet", /tablet|galaxy-?tab|\btab-|kindle/], ["android", /android|galaxy|pixel|oneplus|xiaomi|redmi/], ["phone", /phone/], ["router", /router|gateway|mikrotik|openwrt/],
  ["virtual-machine", /vmware|qemu|virtualbox|proxmox-vm/], ["server", /server|proxmox|\besxi\b/], ["linux-pc", /ubuntu|debian|fedora|\blinux|\barch\b|raspberry|\bpi\b/],
];
const LAPTOP = /laptop|notebook|thinkpad|surface|\bxps\b|\blt\b|-lt\b/, DESKTOP = /desktop|\bpc\b|-pc\b|workstation|\bwin-/;

const infoOf = (address, mac = macOf(address), config = draft) => config.device_info.find((d) => d.device === address || Boolean(mac) && plainMac(d.device) === mac);

// What the admin chose, or a guess: from its name, from what it said when it asked for an address, and from who made its network card.
function deviceKind(device) {
  const mac = plainMac(device.mac), info = infoOf(device.address, mac || undefined);
  if (info && info.kind) return info.kind;
  const seen = network.find((d) => d.address === device.address) || {}, name = `${info ? info.name : ""} ${device.name || seen.name || ""} ${nameOf(device.address)}`.toLowerCase(), maker = (device.maker || seen.maker || "").toLowerCase(), system = seen.system || "";
  const virtual = mac.startsWith("00:15:5d");
  if (/^MSFT/.test(system)) return LAPTOP.test(name) ? "windows-laptop" : "windows-pc";
  const found = KIND_WORDS.find(([, words]) => words.test(name));
  if (found && !(virtual && found[0] === "server")) return found[0];
  if (/^android/i.test(system)) return "android";
  if (/\bmac\b/.test(name)) return "mac";
  if (/^\s*(\S+\s+)*(desktop|laptop|win)-[a-z0-9]{6,}/.test(name) || /windows/.test(name)) return LAPTOP.test(name) ? "windows-laptop" : "windows-pc";  // the names that Windows gives by itself
  if (LAPTOP.test(name)) return "laptop";
  if (DESKTOP.test(name)) return "computer";
  if (virtual) return "virtual-machine";
  const made = KIND_WORDS.find(([, words]) => words.test(maker));
  if (made) return made[0];
  if (/apple/.test(maker)) return "apple";
  if (/ubiquiti|tp-link|netgear|cisco|aruba/.test(maker)) return "router";
  if (/samsung|\blg electronics|motorola|huawei|google/.test(maker)) return "phone";
  if (/intel|dell|lenovo|asus|hewlett|\bhp\b|micro-star|gigabyte|realtek|microsoft|liteon|azurewave|chicony|hon hai/.test(maker)) return "computer";
  return /^.[26ae]/.test(mac) ? "phone" : "other";  // phones make up an address, so that nobody can follow them
}
