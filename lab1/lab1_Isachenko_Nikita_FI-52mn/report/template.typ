// Спільний шаблон звітів з лабораторних робіт (корінь курсу: /template.typ)
#let report(
  number: none,
  title: none,
  student: "Ісаченко Нікіта Сергійович",
  group: "ФІ-52мн",
  body,
) = {
  set document(title: "Лабораторна робота №" + str(number), author: student)
  set page(paper: "a4", margin: 2cm, numbering: "1")
  set text(font: "Times New Roman", size: 12pt, lang: "uk")
  set par(justify: true, leading: 0.65em)
  set heading(numbering: "1.")
  set math.equation(numbering: "(1)")
  show figure.caption: set text(size: 11pt)
  show raw.where(block: true): set text(size: 9pt)
  show raw.where(block: true): block.with(fill: luma(246), inset: 8pt, radius: 3pt, width: 100%)
  set table(stroke: 0.5pt)

  align(center)[
    #text(size: 14pt, weight: "bold")[Лабораторна робота №#number] \
    #text(weight: "bold")[#title] \
    #v(0.3em)
    #student, #group
  ]
  v(0.8em)
  body
}
