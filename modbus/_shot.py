import sys, time, os
PORT = os.environ.get("SHOT_PORT", "8096")
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 900}, color_scheme="light")
    pg.goto(f"http://host.docker.internal:{PORT}/")
    for i, name in enumerate(sys.argv[1:]):
        time.sleep(4 if i == 0 else float(os.environ.get('SHOT_GAP', '22')))
        pg.screenshot(path=f"/out/{name}.png", full_page=True)
    b.close()
