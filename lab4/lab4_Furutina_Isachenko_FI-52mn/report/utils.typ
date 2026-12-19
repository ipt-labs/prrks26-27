// Допоміжні функції звіту
#import "@preview/fletcher:0.5.8": diagram, node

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
#let tiny(body) = { set text(size: 8.5pt); body }
#let out(file, body, breakable: false) = block(breakable: breakable)[
  #text(size: 10pt, style: "italic")[#file]
  #v(-0.5em)
  #body
]

// ---------- Схема ----------
#let tcol = rgb("#1f5fa8")
#let scheme(..args) = align(center, diagram(
  spacing: (14mm, 9mm),
  node-stroke: 0.6pt,
  node-corner-radius: 3pt,
  node-inset: 4pt,
  edge-stroke: 0.7pt + luma(90),
  ..args,
))
#let lbl(name, sub) = align(center, text(size: 8.5pt)[*#name* #if sub != none [\ #text(size: 7.5pt)[#sub]]])
#let nd(p, name, sub: none, fill: white) = node(p, lbl(name, sub), fill: fill)
#let lab(t) = text(size: 8pt, weight: "bold", fill: tcol)[#t]

// ---------- Таблиця порівняння месенджерів ----------
// #msg-table(caption: [...], [Питання], [Signal], [WhatsApp], [Telegram], [Viber], ...)
#let msg-table(caption: none, head: [*Питання*], ..cells) = figure(
  tiny(table(
    columns: (2.5cm, 1fr, 1fr, 1fr, 1fr),
    align: left + top,
    inset: 3.5pt,
    table.header(head, [*Signal*], [*WhatsApp*], [*Telegram*], [*Viber*]),
    ..cells,
  )),
  caption: caption,
)
