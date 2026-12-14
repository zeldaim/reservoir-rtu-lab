"""마크다운 문서 -> 워드(.docx). markdown 으로 HTML 을 만든 뒤 python-docx 로 단락 · 표 · 그림을 옮긴다.

사용: python tools/md_to_docx.py 제출/구현설명서.md 제출/구현설명서.docx
"""
import sys
from html.parser import HTMLParser
from pathlib import Path

import markdown
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

TEAL, NAVY, GREY = RGBColor(0x0E, 0x7C, 0x86), RGBColor(0x0B, 0x2A, 0x3B), RGBColor(0x5B, 0x66, 0x70)
FONT = "Malgun Gothic"

src, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
html = markdown.markdown(src.read_text(encoding="utf-8"), extensions=["tables", "fenced_code", "sane_lists"])

doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
sec.left_margin = sec.right_margin = Cm(1.8)
sec.top_margin = sec.bottom_margin = Cm(1.6)
BODY_W = Cm(21.0 - 3.6)


def set_font(style_or_run, name):
    style_or_run.font.name = name
    rpr = style_or_run.element.get_or_add_rPr() if hasattr(style_or_run.element, "get_or_add_rPr") else style_or_run._element.get_or_add_rPr()
    rpr.get_or_add_rFonts().set(qn("w:eastAsia"), name)


st = doc.styles["Normal"]
st.font.size = Pt(10)
set_font(st, FONT)
st.paragraph_format.space_after = Pt(4)
for lvl, size, color in ((1, 18, NAVY), (2, 14, NAVY), (3, 12, TEAL), (4, 10.5, NAVY)):
    h = doc.styles[f"Heading {lvl}"]
    h.font.size, h.font.color.rgb, h.font.bold = Pt(size), color, True
    set_font(h, FONT)
    h.paragraph_format.space_before, h.paragraph_format.space_after = Pt(10 if lvl > 1 else 0), Pt(4)


def shade(el, fill):
    pr = el.get_or_add_tcPr() if el.tag.endswith("}tc") else el.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pr.append(shd)


def add_run(p, text, fmt, size=None):
    r = p.add_run(text)
    if "strong" in fmt or "b" in fmt:
        r.bold = True
    if "em" in fmt or "i" in fmt:
        r.italic = True
    if "code" in fmt:
        r.font.name = "Consolas"
        r._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), FONT)
        r.font.color.rgb = RGBColor(0x0B, 0x4F, 0x57)
    if "cap" in fmt:
        r.font.size, r.font.color.rgb, r.italic = Pt(9), GREY, True
    if size:
        r.font.size = Pt(size)
    return r


class Conv(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.para = None      # 지금 글자를 넣을 단락
        self.fmt = []         # 열린 인라인 서식 (strong / em / code / cap)
        self.lists = []       # ul / ol 중첩
        self.quote = 0        # blockquote 깊이 (용어 상자)
        self.pre = False      # 코드 블록
        self.table = None     # 표: 행 목록, 각 행 = 셀 목록
        self.cell = None
        self.pcls = []

    def new_para(self, style=None):
        p = doc.add_paragraph(style=style)
        if self.quote:
            shade(p._p, "EAF4F4")
            p.paragraph_format.left_indent = Cm(0.3)
        self.para = p
        return p

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self.table is not None:
            if tag == "tr":
                self.table.append([])
            elif tag in ("th", "td"):
                self.cell = {"head": tag == "th", "runs": []}
                self.table[-1].append(self.cell)
            elif tag in ("strong", "b", "em", "i", "code"):
                self.fmt.append(tag)
            elif tag == "br" and self.cell is not None:
                self.cell["runs"].append(("\n", ()))
            return
        if tag in ("h1", "h2", "h3", "h4"):
            self.para = doc.add_heading(level=int(tag[1]))
        elif tag == "p":
            cls = a.get("class", "")
            self.pcls.append(cls)
            self.new_para()
            if cls == "cap":
                self.para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                self.para.paragraph_format.space_after = Pt(10)
                self.fmt.append("cap")
        elif tag in ("ul", "ol"):
            self.lists.append(tag)
        elif tag == "li":
            style = "List Bullet" if self.lists[-1] == "ul" else "List Number"
            if len(self.lists) > 1:
                style += " 2"
            self.new_para(style)
        elif tag == "blockquote":
            self.quote += 1
        elif tag == "pre":
            self.pre = True
            self.new_para()
            shade(self.para._p, "F1F4F6")
        elif tag in ("strong", "b", "em", "i", "code"):
            self.fmt.append(tag)
        elif tag == "table":
            self.table = []
        elif tag == "img":
            p = self.new_para()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.keep_with_next = True
            p.add_run().add_picture(str((src.parent / a["src"]).resolve()), width=BODY_W)
            self.para = None
        elif tag == "br" and self.para is not None:
            self.para.add_run().add_break()

    def handle_endtag(self, tag):
        if tag in ("strong", "b", "em", "i", "code"):
            if tag in self.fmt:
                del self.fmt[len(self.fmt) - 1 - self.fmt[::-1].index(tag)]
            return
        if self.table is not None:
            if tag in ("th", "td"):
                self.cell = None
            elif tag == "table":
                self.flush_table()
                self.table = None
            return
        if tag in ("h1", "h2", "h3", "h4", "li"):
            self.para = None
        elif tag == "p":
            if self.pcls and self.pcls.pop() == "cap" and "cap" in self.fmt:
                self.fmt.remove("cap")
            self.para = None
        elif tag in ("ul", "ol"):
            self.lists.pop()
            self.para = None
        elif tag == "blockquote":
            self.quote -= 1
            self.para = None
        elif tag == "pre":
            self.pre, self.para = False, None

    def handle_data(self, data):
        if self.table is not None:
            if self.cell is not None:
                self.cell["runs"].append((data.replace("\n", " "), tuple(self.fmt)))
            return
        if self.pre:
            lines = data.rstrip("\n").split("\n")
            for i, line in enumerate(lines):
                r = self.para.add_run(line)
                r.font.name, r.font.size = "Consolas", Pt(8.5)
                if i < len(lines) - 1:
                    r.add_break()
            return
        data = data.replace("\n", " ")
        if self.para is None:
            if not data.strip():
                return
            self.new_para()
            data = data.lstrip()
        add_run(self.para, data, self.fmt)

    def flush_table(self):
        rows = [r for r in self.table if r]
        if not rows:
            return
        ncol = max(len(r) for r in rows)
        t = doc.add_table(rows=len(rows), cols=ncol)
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        for i, row in enumerate(rows):
            for j, c in enumerate(row):
                cell = t.cell(i, j)
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                for text, fmt in c["runs"]:
                    if text == "\n":
                        p.add_run().add_break()
                        continue
                    r = add_run(p, text, fmt, size=8.5)
                    if c["head"]:
                        r.bold, r.font.color.rgb = True, RGBColor(0xFF, 0xFF, 0xFF)
                if c["head"]:
                    shade(cell._tc, "0E7C86")
        doc.add_paragraph().paragraph_format.space_after = Pt(0)


Conv().feed(html)
doc.save(out)
print("ok", out, out.stat().st_size)
