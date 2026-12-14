"""마크다운 문서 -> 인쇄용 HTML -> PDF (Edge 헤드리스). 그림은 문서 기준 상대 경로를 그대로 쓴다.

사용: python tools/md_to_pdf.py 제출/구현설명서.md 출력.pdf
"""
import subprocess
import tempfile
import sys
import time
from pathlib import Path

import markdown

src, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
body = markdown.markdown(src.read_text(encoding="utf-8"), extensions=["tables", "fenced_code", "sane_lists"])
css = """
@page { size: A4; margin: 16mm 15mm 16mm 15mm; }
body { font-family: 'Malgun Gothic', sans-serif; font-size: 10pt; line-height: 1.6; color: #13242E; }
h1 { font-size: 20pt; color: #0B2A3B; border-bottom: 3px solid #0E7C86; padding-bottom: 6px; }
h2 { font-size: 15pt; color: #0B2A3B; border-left: 6px solid #0E7C86; padding-left: 8px; margin-top: 26px; page-break-after: avoid; }
h3 { font-size: 12pt; color: #0E7C86; margin-top: 18px; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 9pt; page-break-inside: auto; }
tr { page-break-inside: avoid; }
th { background: #0E7C86; color: #fff; padding: 4px 6px; text-align: left; }
td { border: 1px solid #D0D7DE; padding: 4px 6px; vertical-align: top; }
tr:nth-child(even) td { background: #F4F8F9; }
code { font-family: Consolas, 'Malgun Gothic', monospace; font-size: 9pt; color: #0B4F57; }   /* 파일 이름 등: 배경 상자 없이 글꼴 · 색만 */
pre { background: #F1F4F6; border: 1px solid #D0D7DE; padding: 8px; font-size: 8.5pt; white-space: pre-wrap; page-break-inside: avoid; }
pre code { background: none; padding: 0; }
blockquote { margin: 8px 0; padding: 6px 12px; background: #EAF4F4; border-left: 4px solid #0E7C86; color: #33444F; }
img { max-width: 100%; display: block; margin: 8px auto; }
p em { color: #5B6670; font-size: 9pt; }
hr { border: none; border-top: 1px solid #D0D7DE; margin: 18px 0; }
h4 { font-size: 10.5pt; color: #0B2A3B; margin: 12px 0 4px; break-after: avoid; page-break-after: avoid; }
.fig { break-inside: avoid; page-break-inside: avoid; margin: 10px 0 12px; }
.fig img { width: 100%; max-width: 100%; }
.cap { color: #5B6670; font-size: 9pt; margin: 2px 0 0; }
p em { color: #5B6670; font-size: 9pt; }
blockquote { break-inside: avoid; page-break-inside: avoid; }
blockquote ul { margin: 2px 0 0; padding-left: 18px; }
blockquote p { margin: 2px 0; }
h2, h3 { break-after: avoid; }
table { break-before: avoid; }
blockquote strong { color: #0B2A3B; }
"""
html = src.with_suffix(".print.html")
html.write_text(f'<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>{src.stem}</title><style>{css}</style></head><body>{body}</body></html>',
                encoding="utf-8")
edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
profile = Path(tempfile.gettempdir()) / "rtu-edge-pdf-profile"
out.unlink(missing_ok=True)
subprocess.run([edge, "--headless=new", "--disable-gpu", f"--user-data-dir={profile}", "--no-pdf-header-footer",
                f"--print-to-pdf={out}", html.as_uri()], check=False, timeout=120)
for _ in range(60):
    if out.exists() and out.stat().st_size > 0:
        break
    time.sleep(1)
html.unlink(missing_ok=True)
print("ok" if out.exists() else "FAIL", out, out.stat().st_size if out.exists() else 0)
