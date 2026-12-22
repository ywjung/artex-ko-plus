package report

import (
	"html"
	"regexp"
	"strings"
)

// Document is a report built once and written as Markdown, or as an HTML page
// laid out for printing (or saving as PDF from the print dialog). Its text is
// plain: whatever a logged value holds is shown as written, never read as
// markup.
type Document struct {
	Title  string
	blocks []docBlock
}

// Column is a table column; Right aligns numbers.
type Column struct {
	Name  string
	Right bool
}

type docBlock struct {
	level int // of a heading
	text  string
	items []string
	head  []Column
	rows  [][]string
}

// Section starts a section; Subsection one within it.
func (d *Document) Section(title string) {
	d.blocks = append(d.blocks, docBlock{level: 2, text: title})
}
func (d *Document) Subsection(title string) {
	d.blocks = append(d.blocks, docBlock{level: 3, text: title})
}

// Para adds a paragraph.
func (d *Document) Para(text string) { d.blocks = append(d.blocks, docBlock{text: text}) }

// List adds a bulleted list; an empty one is left out.
func (d *Document) List(items ...string) {
	if len(items) > 0 {
		d.blocks = append(d.blocks, docBlock{items: items})
	}
}

// Table adds a table whose rows have one cell per column.
func (d *Document) Table(head []Column, rows [][]string) {
	d.blocks = append(d.blocks, docBlock{head: head, rows: rows})
}

// markdownEscaper keeps text from being read as Markdown or inline HTML.
var markdownEscaper = strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", `\<`, ">", `\>`,
	"|", `\|`, " ~ ", " ~ ", "~", `\~`)

var markdownEntity = regexp.MustCompile(`&(#?\w+;)`)

// markdownText writes text on one line, inside a heading or a table cell.
func markdownText(text string) string {
	return markdownEntity.ReplaceAllString(markdownEscaper.Replace(strings.Join(strings.Fields(text), " ")), `\&$1`)
}

// markdownLine writes text as a line of its own, where a first character
// could otherwise start a heading or a list.
func markdownLine(text string) string {
	text = markdownText(text)
	if text != "" && strings.ContainsRune("#+-=", rune(text[0])) {
		text = `\` + text
	}
	return text
}

// Markdown writes the document as GitHub-flavored Markdown.
func (d *Document) Markdown() string {
	var b strings.Builder
	b.WriteString("# " + markdownText(d.Title) + "\n")
	for _, block := range d.blocks {
		b.WriteString("\n")
		switch {
		case block.level > 0:
			b.WriteString(strings.Repeat("#", block.level) + " " + markdownText(block.text) + "\n")
		case block.items != nil:
			for _, item := range block.items {
				b.WriteString("- " + markdownLine(item) + "\n")
			}
		case block.head != nil:
			for _, c := range block.head {
				b.WriteString("| " + markdownText(c.Name) + " ")
			}
			b.WriteString("|\n")
			for _, c := range block.head {
				if c.Right {
					b.WriteString("| ---: ")
				} else {
					b.WriteString("| --- ")
				}
			}
			b.WriteString("|\n")
			for _, row := range block.rows {
				for _, cell := range row {
					b.WriteString("| " + markdownText(cell) + " ")
				}
				b.WriteString("|\n")
			}
		default:
			b.WriteString(markdownLine(block.text) + "\n")
		}
	}
	return b.String()
}

// The page allows itself no script and loads nothing.
const documentHead = `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>`

const documentStyle = `</title>
<style>
@page { size: A4; margin: 14mm 12mm; }
body { max-width: 960px; margin: 24px auto; padding: 0 16px; color: #1a1a1a; background: #fff;
  font: 13px/1.55 "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", system-ui, sans-serif; }
h1 { font-size: 22px; margin: 0 0 12px; }
h2 { font-size: 16px; margin: 26px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #bbb; }
h3 { font-size: 13.5px; margin: 16px 0 6px; }
p { margin: 6px 0; }
ul { margin: 6px 0; padding-left: 20px; }
table { width: 100%; border-collapse: collapse; margin: 8px 0; font-size: 11.5px; }
th, td { border: 1px solid #ccc; padding: 4px 6px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f2f2f2; white-space: nowrap; }
.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
@media print {
  body { max-width: none; margin: 0; padding: 0; font-size: 10.5px; }
  table { font-size: 9px; }
  h2, h3 { break-after: avoid; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
}
</style>
</head>
<body>
`

// HTML writes the document as one page of its own.
func (d *Document) HTML() string {
	var b strings.Builder
	b.WriteString(documentHead + html.EscapeString(d.Title) + documentStyle)
	b.WriteString("<h1>" + html.EscapeString(d.Title) + "</h1>\n")
	cell := func(tag string, c Column, text string) {
		b.WriteString("<" + tag)
		if c.Right {
			b.WriteString(` class="n"`)
		}
		b.WriteString(">" + html.EscapeString(text) + "</" + tag + ">")
	}
	for _, block := range d.blocks {
		switch {
		case block.level == 2:
			b.WriteString("<h2>" + html.EscapeString(block.text) + "</h2>\n")
		case block.level > 0:
			b.WriteString("<h3>" + html.EscapeString(block.text) + "</h3>\n")
		case block.items != nil:
			b.WriteString("<ul>\n")
			for _, item := range block.items {
				b.WriteString("<li>" + html.EscapeString(item) + "</li>\n")
			}
			b.WriteString("</ul>\n")
		case block.head != nil:
			b.WriteString("<table>\n<thead><tr>")
			for _, c := range block.head {
				cell("th", c, c.Name)
			}
			b.WriteString("</tr></thead>\n<tbody>\n")
			for _, row := range block.rows {
				b.WriteString("<tr>")
				for i, text := range row {
					cell("td", block.head[i], text)
				}
				b.WriteString("</tr>\n")
			}
			b.WriteString("</tbody>\n</table>\n")
		default:
			b.WriteString("<p>" + html.EscapeString(block.text) + "</p>\n")
		}
	}
	b.WriteString("</body>\n</html>\n")
	return b.String()
}
