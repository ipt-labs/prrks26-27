// Допоміжні функції звіту
#import "@preview/fletcher:0.5.8" as fletcher: diagram, node, edge

// Лістинг файлу з кодом
#let listing(path, lang: "matlab") = raw(read(path), lang: lang, block: true)

// ---------- Посилання: нумерація за порядком першої згадки ----------
// Використання у звіті:
//   #let refs = (
//     rfc9846: [RFC 9846. The TLS Protocol Version 1.3. URL: https://...],
//     curl: [curl man page. URL: https://curl.se/docs/manpage.html],
//   )
//   Текст #c("rfc9846").            -> [1]
//   Текст #c("rfc9846", "curl").    -> [1, 2]
//   Текст #cs("rfc9846", [§4.2]).   -> [1, §4.2]
//   = Перелік використаних джерел
//   #sources(refs, suffix: " (дата звернення: ...)")
// Номер джерела = порядок його першої згадки в тексті.
// У перелік потрапляють лише згадані джерела; порядок ключів у refs неважливий.
// Ключ, якого немає в refs, дає помилку компіляції.
#let cited = state("cited", ())
#let reg(ks) = for k in ks {
  cited.update(a => if k in a { a } else { a + (k,) })
}
#let num(k) = context { str(cited.get().position(x => x == k) + 1) }
// [N, M]
#let c(..keys) = {
  let ks = keys.pos()
  reg(ks)
  context {
    let a = cited.get()
    "[" + ks.map(k => str(a.position(x => x == k) + 1)).join(", ") + "]"
  }
}
// [N, §x]
#let cs(k, loc) = { reg((k,)); [\[#num(k), #loc\]] }

// Перелік джерел у порядку першої згадки
#let sources(refs, suffix: none) = context {
  let a = cited.final()
  for k in a { assert(k in refs, message: "unknown ref " + k) }
  set par(justify: false, spacing: 0.5em)
  set text(size: 10.5pt)
  enum(numbering: "1.", ..a.map(k => [#refs.at(k)#suffix]))
}

// ---------- Оформлення ----------
#let small(body) = { set text(size: 9.5pt); body }
#let tiny(body) = { set text(size: 9pt); body }
#let out(file, body, breakable: false) = block(breakable: breakable)[
  #text(size: 10pt, style: "italic")[#file]
  #v(-0.5em)
  #body
]

// ---------- Схеми: спільний стиль для всіх сценаріїв ----------
#let tcol = rgb("#1f5fa8")
#let scheme(..args) = align(center, diagram(
  spacing: (7mm, 5mm),
  node-stroke: 0.6pt,
  node-corner-radius: 3pt,
  node-inset: 4pt,
  edge-stroke: 0.6pt + luma(110),
  ..args,
))
#let lbl(name, sub) = align(center, text(size: 8.5pt)[*#name* #if sub != none [\ #text(size: 7.5pt)[#sub]]])
// локальна мережа / підмережа
#let lan(p, name, sub: none) = node(p, lbl(name, sub), fill: rgb("#e9f2e1"))
// вузол IPsec (шлюз або хост, що тримає SA)
#let gw(p, name, sub: none) = node(p, lbl(name, sub), fill: rgb("#fdeccb"), stroke: 0.9pt)
// проміжний вузол без IPsec (NAT)
#let mid(p, name, sub: none) = node(p, lbl(name, sub), stroke: (dash: "dashed", thickness: 0.6pt))
// недовірена мережа
#let inet(p, txt: [Інтернет]) = node(p, box(width: 22mm, height: 9mm, align(center + horizon, text(size: 7.5pt, fill: luma(80))[#txt])),
  shape: fletcher.shapes.ellipse, stroke: (paint: luma(140), dash: "dashed", thickness: 0.6pt), fill: luma(245), inset: 3pt)
// захищений канал IPsec
#let tun(a, b, label: [IPsec ESP, tunnel], bend: 28deg, side: left) = edge(a, b, "<=>", stroke: 0.9pt + tcol, bend: bend,
  label: text(size: 7.5pt, fill: tcol, weight: "bold")[#label], label-side: side, label-fill: white)

#let pkt(..cells) = {
  set text(size: 8pt)
  box(stack(dir: ltr, ..cells.pos().map(((t, k)) => box(
    inset: (x: 4pt, y: 4pt), stroke: 0.5pt,
    fill: if k == "e" { rgb("#d6e4f5") } else if k == "a" { rgb("#fdeccb") } else { white },
    t))))
}
