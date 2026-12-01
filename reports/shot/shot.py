"""index.html → PNG. 로케일을 꼭 준다 (없으면 일부 페이지가 Intl 예외로 그려지지 않는다 - ZenSOC Grafana 에서 겪음)."""
import sys
from playwright.sync_api import sync_playwright

src, out = sys.argv[1], sys.argv[2]
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 800}, locale="ko-KR", timezone_id="Asia/Seoul")
    pg.goto(f"file://{src}")
    pg.wait_for_timeout(500)
    pg.screenshot(path=out, full_page=True)
    b.close()
print(out)
