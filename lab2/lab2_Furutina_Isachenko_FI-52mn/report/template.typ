// Спільний шаблон звітів з лабораторних робіт (корінь курсу: /template.typ)
#let report(
  number: none,
  title: none,
  authors: ("Ісаченко Нікіта", "Фурутіна Євгенія"),
  group: "ФІ-52мн",
  body,
) = {
  set document(title: "Лабораторна робота №" + str(number), author: authors)
  set page(paper: "a4", margin: 2cm, numbering: "1")
  set text(font: "Times New Roman", size: 12pt, lang: "uk")
  set par(justify: true, leading: 0.65em)
  // Рівень 1 — лише заголовок роботи (без номера); розділи — з рівня 2: 1., 1.1., …
  set heading(numbering: (..n) => if n.pos().len() > 1 { numbering("1.", ..n.pos().slice(1)) })
  show heading.where(level: 1): set text(size: 12pt)
  set math.equation(numbering: "(1)")
  show figure.caption: set text(size: 11pt)
  show raw.where(block: true): set text(size: 9pt)
  show raw.where(block: true): block.with(fill: luma(246), inset: 8pt, radius: 3pt, width: 100%)
  set table(stroke: 0.5pt)

  align(center)[
    #heading(level: 1, numbering: none)[#text(size: 14pt)[Лабораторна робота №#number] \ #title]
    #v(0.3em)
    #authors.join(", "), #group
  ]
  v(0.8em)
  body
}
