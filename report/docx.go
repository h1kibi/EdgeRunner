package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// FindingsDocx 把一批 findings 渲染成 Word 可直接打开的 OOXML(.docx) 文档。
// 内容与 FindingsMarkdown 对齐：汇总、按严重等级分组、逐条明细、复现步骤、
// 证据与关联流量证据。项目没有 OOXML 库依赖；为单一导出引入完整文档库会
// 增加发布体积与供应链面，因此这里生成固定的最小部件集，并由 report 测试
// 校验 zip 结构与各部件 XML 可解析。
func FindingsDocx(fs []*db.DBFinding, generatedAt time.Time) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	d := &docxWriter{}
	d.heading(1, "漏洞发现汇总报告")
	d.labeledParagraph("生成时间：", generatedAt.Format("2006-01-02 15:04:05"))
	d.labeledParagraph("发现总数：", fmt.Sprintf("%d 个", len(items)))

	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	d.heading(2, "摘要")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		d.labeledParagraph(s.label+"：", fmt.Sprintf("%d 个", counts[s.key]))
	}

	if len(items) == 0 {
		d.paragraph("", docxRun{text: "无匹配的漏洞。"})
	} else {
		d.heading(2, "漏洞明细")
		for i, f := range items {
			d.heading(2, fmt.Sprintf("%d. [%s] %s", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f)))
			if f.VulnClass != "" {
				d.labeledParagraph("类别：", f.VulnClass)
			}
			d.labeledParagraph("状态：", nz(f.Status, "pending"))
			if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
				d.labeledParagraph("所属任务：", desc)
			}
			d.labeledParagraph("发现时间：", f.CreatedAt.Format("2006-01-02 15:04:05"))
			if s := strings.TrimSpace(f.Summary); s != "" {
				d.heading(3, "概述")
				d.textParagraphs(s)
			}
			if e := strings.TrimSpace(f.Evidence); e != "" {
				d.heading(3, "证据")
				d.codeBlock(e)
			}
			d.reproduction(f.Reproduction)
			if rep := strings.TrimSpace(f.Report); rep != "" {
				d.heading(3, "详细报告")
				d.textParagraphs(rep)
			}
			d.trafficEvidence(f)
		}
	}

	body := d.body.String()
	document := xmlHeader + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		body + docxSectionProperties + `</w:body></w:document>`
	return buildDocxZip([]docxFile{
		{"[Content_Types].xml", docxContentTypes},
		{"_rels/.rels", docxPackageRels},
		{"docProps/core.xml", docxCoreProperties(generatedAt)},
		{"word/document.xml", document},
		{"word/_rels/document.xml.rels", docxDocumentRels},
		{"word/styles.xml", docxStyles},
	})
}

type docxFile struct {
	name    string
	content string
}

type docxRun struct {
	text string
	bold bool
}

type docxWriter struct {
	body strings.Builder
}

func (d *docxWriter) heading(level int, text string) {
	d.paragraphStyle(fmt.Sprintf("Heading%d", level), docxRun{text: text})
}

func (d *docxWriter) paragraph(style string, runs ...docxRun) {
	d.paragraphStyle(style, runs...)
}

func (d *docxWriter) labeledParagraph(label, value string) {
	d.paragraphStyle("", docxRun{text: label, bold: true}, docxRun{text: value})
}

func (d *docxWriter) paragraphStyle(style string, runs ...docxRun) {
	d.body.WriteString(`<w:p>`)
	if style != "" {
		fmt.Fprintf(&d.body, `<w:pPr><w:pStyle w:val="%s"/></w:pPr>`, style)
	}
	for _, run := range runs {
		d.body.WriteString(`<w:r>`)
		if run.bold {
			d.body.WriteString(`<w:rPr><w:b/></w:rPr>`)
		}
		fmt.Fprintf(&d.body, `<w:t xml:space="preserve">%s</w:t></w:r>`, docxEscape(run.text))
	}
	d.body.WriteString(`</w:p>`)
}

// textParagraphs 把自由文本按行拆成段落，保留正文中的换行结构。
func (d *docxWriter) textParagraphs(text string) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		d.paragraph("", docxRun{text: line})
	}
}

// codeBlock 用等宽字体逐行渲染请求/响应等代码内容，保留空白。
func (d *docxWriter) codeBlock(text string) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		d.paragraphStyle("Code", docxRun{text: line})
	}
}

func (d *docxWriter) reproduction(rep db.Reproduction) {
	d.heading(3, "复现步骤")
	if rep.Status() == db.ReproductionIncomplete {
		d.paragraph("", docxRun{text: "复现步骤不完整。"})
	}
	if len(rep.Steps) == 0 {
		return
	}
	if entry := redactReproduction(rep.EntryPoint); entry != "" {
		d.labeledParagraph("入口：", entry)
	}
	prerequisites := make([]string, 0, len(rep.Prerequisites))
	for _, prerequisite := range rep.Prerequisites {
		if prerequisite = redactReproduction(prerequisite); prerequisite != "" {
			prerequisites = append(prerequisites, prerequisite)
		}
	}
	if len(prerequisites) > 0 {
		d.paragraph("", docxRun{text: "前置条件：", bold: true})
		for _, prerequisite := range prerequisites {
			d.paragraphStyle("Bullet", docxRun{text: "• " + prerequisite})
		}
	}
	for i, step := range rep.Steps {
		d.heading(4, fmt.Sprintf("步骤 %d", i+1))
		if request := redactReproduction(step.Request); request != "" {
			d.paragraph("", docxRun{text: "请求：", bold: true})
			d.codeBlock(request)
		}
		if response := redactReproduction(step.Response); response != "" {
			d.paragraph("", docxRun{text: "响应：", bold: true})
			d.codeBlock(response)
		}
		if expected := redactReproduction(step.Expected); expected != "" {
			d.labeledParagraph("预期：", expected)
		}
		if proves := redactReproduction(step.Proves); proves != "" {
			d.labeledParagraph("证明：", proves)
		}
		refs := make([]string, 0, len(step.EvidenceRefs))
		for _, ref := range step.EvidenceRefs {
			if ref = redactReproduction(ref); ref != "" {
				refs = append(refs, ref)
			}
		}
		if len(refs) > 0 {
			d.labeledParagraph("证据引用：", strings.Join(refs, "、"))
		}
		if trafficID := redactReproduction(step.TrafficID); trafficID != "" {
			if step.EvidenceStatus == db.ReproductionEvidenceUnverified {
				trafficID += "（未核验）"
			}
			d.labeledParagraph("流量编号：", trafficID)
		}
	}
	if provenance := redactReproduction(rep.Provenance); provenance != "" {
		d.labeledParagraph("来源：", provenance)
	}
}

func (d *docxWriter) trafficEvidence(f *db.DBFinding) {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return
	}
	d.heading(3, "关联流量证据")
	d.paragraph("", docxRun{text: fmt.Sprintf("证据版本：%d；绑定数量：%d。", f.EvidenceVersion, len(f.TrafficBindings))})
	if stale {
		d.paragraph("", docxRun{text: "证据已变更，详细报告待更新。"})
	}
	for i, b := range f.TrafficBindings {
		line := fmt.Sprintf("%d. 证据 #%d · %s — %s %s，状态码 %d", i+1, b.ID, b.Role, b.Snapshot.Method, b.Snapshot.URL, b.Snapshot.Status)
		d.paragraphStyle("Bullet", docxRun{text: line})
		if b.Note != "" {
			d.paragraphStyle("Bullet", docxRun{text: b.Note})
		}
	}
}

// buildDocxZip 按 OOXML 部件顺序写入 zip。所有部件均为 UTF-8 XML。
func buildDocxZip(files []docxFile) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, file := range files {
		w, err := zw.Create(file.name)
		if err != nil {
			zw.Close()
			return nil, err
		}
		if _, err = io.WriteString(w, file.content); err != nil {
			zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// docxEscape 先清洗 XML 1.0 不允许的字符，再用 encoding/xml 转义文本节点。
func docxEscape(text string) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	var clean strings.Builder
	clean.Grow(len(text))
	for _, r := range text {
		if r == '\t' || r == '\n' || r == '\r' || (r >= 0x20 && r != 0xFFFE && r != 0xFFFF) {
			clean.WriteRune(r)
		}
	}
	var escaped bytes.Buffer
	_ = xml.EscapeText(&escaped, []byte(clean.String()))
	return escaped.String()
}

const xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`

const docxSectionProperties = `<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="851" w:footer="992" w:gutter="0"/></w:sectPr>`

const docxContentTypes = xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
	`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
	`<Default Extension="xml" ContentType="application/xml"/>` +
	`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
	`<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>` +
	`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>` +
	`</Types>`

const docxPackageRels = xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
	`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
	`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>` +
	`</Relationships>`

const docxDocumentRels = xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
	`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
	`</Relationships>`

const docxStyles = xmlHeader + `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
	`<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Microsoft YaHei"/><w:sz w:val="21"/></w:rPr></w:rPrDefault>` +
	`<w:pPrDefault><w:pPr><w:spacing w:after="120"/></w:pPr></w:pPrDefault></w:docDefaults>` +
	`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="100"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="160" w:after="80"/><w:outlineLvl w:val="3"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:shd w:val="clear" w:color="auto" w:fill="F5F5F5"/><w:ind w:left="240"/></w:pPr><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="Consolas"/><w:sz w:val="18"/></w:rPr></w:style>` +
	`<w:style w:type="paragraph" w:styleId="Bullet"><w:name w:val="Bullet"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="60"/><w:ind w:left="420" w:hanging="240"/></w:pPr></w:style>` +
	`</w:styles>`

func docxCoreProperties(generatedAt time.Time) string {
	return xmlHeader + `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<dc:title>漏洞发现汇总报告</dc:title>` +
		`<dc:creator>EdgeRunner</dc:creator>` +
		fmt.Sprintf(`<dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>`, generatedAt.UTC().Format(time.RFC3339)) +
		`</cp:coreProperties>`
}
