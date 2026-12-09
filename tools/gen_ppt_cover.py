"""PPT 앞장 대표이미지 (1920x1080). 사용: python tools/gen_ppt_cover.py docs/ppt/img  (PNG 는 Edge 헤드리스로 변환)."""
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)

BG, PANEL, LINE = "#0B1F2E", "#112B3C", "#1F4A63"
WATER, WATER2, RED, INK, MUTED = "#2BB3C0", "#1C7293", "#FF3B5C", "#FFFFFF", "#9FB6C6"
FONT = "'Malgun Gothic','Noto Sans KR','Apple SD Gothic Neo',sans-serif"


def build(with_title: bool) -> str:
    p = []
    a = p.append
    a(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1920 1080" width="1920" height="1080" '
      f'font-family="{FONT}" role="img" aria-label="무인 배수지 RTU 보안 관제 대표 이미지">')
    a(f'<defs><linearGradient id="w" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{WATER}" stop-opacity=".95"/>'
      f'<stop offset="1" stop-color="{WATER2}" stop-opacity=".95"/></linearGradient>'
      f'<marker id="ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0L10,5L0,10z" fill="{WATER}"/></marker>'
      f'<marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0L10,5L0,10z" fill="{RED}"/></marker></defs>')
    a(f'<rect width="1920" height="1080" fill="{BG}"/>')
    # 배경의 얇은 수위 눈금 (장식이 아니라 모티프: 수위)
    for i in range(0, 12):
        y = 70 + i * 80
        a(f'<line x1="0" y1="{y}" x2="40" y2="{y}" stroke="{LINE}" stroke-width="2"/>')
        a(f'<line x1="1880" y1="{y}" x2="1920" y2="{y}" stroke="{LINE}" stroke-width="2"/>')

    # ── 제목 ──
    if with_title:
        a(f'<text x="100" y="118" font-size="26" fill="{WATER}" font-weight="700" letter-spacing="2">임베디드프로그래밍 · OT 기반시설 보안</text>')
        a(f'<text x="100" y="236" font-size="96" fill="{INK}" font-weight="800">무인 배수지 RTU</text>')
        a(f'<text x="100" y="344" font-size="96" fill="{INK}" font-weight="800">보안 관제</text>')
        a(f'<text x="100" y="412" font-size="32" fill="{MUTED}">장치 · 망분리 · 탐지와 자동 대응 · 검증까지 한 번에 만든 시스템</text>')

    # ── 탱크 + RTU 일러스트 (오른쪽) ──
    a('<g transform="translate(0,150)">')
    ox, oy = 1020, 90
    # 유입 배관 + 펌프
    a(f'<path d="M{ox},{oy+300} H{ox+120}" stroke="{WATER2}" stroke-width="16" fill="none"/>')
    a(f'<circle cx="{ox+60}" cy="{oy+300}" r="30" fill="{PANEL}" stroke="{WATER}" stroke-width="4"/>')
    a(f'<path d="M{ox+46},{oy+286} L{ox+76},{oy+300} L{ox+46},{oy+314}z" fill="{WATER}"/>')
    a(f'<text x="{ox+60}" y="{oy+362}" font-size="20" fill="{MUTED}" text-anchor="middle">유입 펌프</text>')
    # 탱크
    tx, ty, tw, th = ox + 120, oy + 90, 280, 290
    a(f'<rect x="{tx}" y="{ty}" width="{tw}" height="{th}" rx="18" fill="#0E2536" stroke="{WATER}" stroke-width="4"/>')
    a(f'<clipPath id="tk"><rect x="{tx+4}" y="{ty+4}" width="{tw-8}" height="{th-8}" rx="14"/></clipPath>')
    wy = ty + 120
    a(f'<g clip-path="url(#tk)"><path d="M{tx},{wy} q35,-20 70,0 t70,0 t70,0 t70,0 V{ty+th} H{tx}z" fill="url(#w)"/></g>')
    # 고수위 보호선
    a(f'<line x1="{tx-14}" y1="{ty+44}" x2="{tx+tw+14}" y2="{ty+44}" stroke="{RED}" stroke-width="3" stroke-dasharray="10 7"/>')
    a(f'<text x="{tx+tw+22}" y="{ty+50}" font-size="20" fill="{RED}">넘침 보호</text>')
    # 초음파 센서
    a(f'<rect x="{tx+tw/2-34}" y="{ty-48}" width="68" height="34" rx="8" fill="{PANEL}" stroke="{WATER}" stroke-width="3"/>')
    for k, r in enumerate((14, 26, 38)):
        a(f'<path d="M{tx+tw/2-r},{ty-6+k*0} q{r},{r*0.55} {2*r},0" stroke="{WATER}" stroke-width="2" fill="none" opacity="{1-k*0.25}"/>')
    a(f'<text x="{tx+tw/2}" y="{ty-60}" font-size="20" fill="{MUTED}" text-anchor="middle">초음파 수위 센서</text>')
    a(f'<text x="{tx+tw/2}" y="{ty+th+34}" font-size="22" fill="{INK}" text-anchor="middle" font-weight="700">배수지</text>')
    # 유출 밸브
    vx = tx + tw
    a(f'<path d="M{vx},{oy+330} H{vx+110}" stroke="{WATER2}" stroke-width="16" fill="none"/>')
    a(f'<circle cx="{vx+56}" cy="{oy+330}" r="26" fill="{PANEL}" stroke="{WATER}" stroke-width="4"/>')
    a(f'<path d="M{vx+42},{oy+316} L{vx+70},{oy+344} M{vx+70},{oy+316} L{vx+42},{oy+344}" stroke="{WATER}" stroke-width="4"/>')
    a(f'<text x="{vx+56}" y="{oy+392}" font-size="20" fill="{MUTED}" text-anchor="middle">유출 밸브</text>')

    # RTU 박스
    rx_, ry_, rw, rh = 1650, 130, 230, 196
    a(f'<rect x="{rx_}" y="{ry_}" width="{rw}" height="{rh}" rx="14" fill="{PANEL}" stroke="{WATER}" stroke-width="4"/>')
    a(f'<text x="{rx_+rw/2}" y="{ry_+42}" font-size="28" fill="{INK}" text-anchor="middle" font-weight="800">ESP32 RTU</text>')
    a(f'<rect x="{rx_+24}" y="{ry_+62}" width="{rw-48}" height="44" rx="6" fill="#06141E" stroke="{LINE}" stroke-width="2"/>')
    a(f'<text x="{rx_+rw/2}" y="{ry_+92}" font-size="21" fill="{WATER}" text-anchor="middle" font-family="Consolas,monospace">LV 112 AUTO</text>')
    a(f'<text x="{rx_+rw/2}" y="{ry_+140}" font-size="20" fill="{MUTED}" text-anchor="middle">MicroPython · C++</text>')
    a(f'<text x="{rx_+rw/2}" y="{ry_+170}" font-size="20" fill="{MUTED}" text-anchor="middle">Wokwi 시뮬레이터</text>')
    # 센서/밸브 → RTU 연결선
    a(f'<path d="M{tx+tw/2+34},{ty-31} H1600 V{ry_+30} H{rx_}" stroke="{WATER}" stroke-width="3" fill="none" marker-end="url(#ar)"/>')
    a(f'<path d="M{vx+82},{oy+330} H1600 V{ry_+120} H{rx_}" stroke="{WATER}" stroke-width="3" fill="none" stroke-dasharray="3 0" marker-end="url(#ar)"/>')
    # 가상 CAN ECU
    a(f'<rect x="{rx_-6}" y="{ry_+rh+34}" width="116" height="62" rx="10" fill="{PANEL}" stroke="{LINE}" stroke-width="3"/>')
    a(f'<text x="{rx_+52}" y="{ry_+rh+60}" font-size="19" fill="{INK}" text-anchor="middle">센서 ECU</text>')
    a(f'<text x="{rx_+52}" y="{ry_+rh+84}" font-size="17" fill="{MUTED}" text-anchor="middle">가상 CAN</text>')
    a(f'<rect x="{rx_+124}" y="{ry_+rh+34}" width="116" height="62" rx="10" fill="{PANEL}" stroke="{LINE}" stroke-width="3"/>')
    a(f'<text x="{rx_+182}" y="{ry_+rh+60}" font-size="19" fill="{INK}" text-anchor="middle">구동 ECU</text>')
    a(f'<text x="{rx_+182}" y="{ry_+rh+84}" font-size="17" fill="{MUTED}" text-anchor="middle">안전 로직</text>')
    a(f'<path d="M{rx_+52},{ry_+rh+34} V{ry_+rh+8} H{rx_+182} V{ry_+rh+34}" stroke="{LINE}" stroke-width="3" fill="none"/>')
    a(f'<line x1="{rx_+115}" y1="{ry_+rh+8}" x2="{rx_+115}" y2="{ry_+rh}" stroke="{LINE}" stroke-width="3"/>')

    a('</g>')
    # ── 키워드 띠 (표지는 디자인 위주: 수치 · 카드는 다음 장으로) ──
    chips = ["현장 장치", "구역 분리", "탐지 · 대응", "사고 보고", "검증 · 공급망"]
    cw, gap, x0, y0 = 300, 52, 100, 900
    for i, t in enumerate(chips):
        x = x0 + i * (cw + gap)
        a(f'<rect x="{x}" y="{y0}" width="{cw}" height="70" rx="35" fill="{PANEL}" stroke="{LINE}" stroke-width="2"/>')
        a(f'<circle cx="{x+36}" cy="{y0+35}" r="12" fill="{WATER}"/>')
        a(f'<text x="{x+64}" y="{y0+45}" font-size="28" fill="{INK}" font-weight="700">{t}</text>')
        if i < 4:
            a(f'<path d="M{x+cw+6},{y0+35} h{gap-16}" stroke="{WATER}" stroke-width="4" marker-end="url(#ar)"/>')
    a(f'<text x="100" y="1034" font-size="20" fill="{MUTED}">Wokwi 시뮬레이터 · 한 PC 의 도커 테스트베드 - 실제 시설이 아님</text>')
    a('</svg>')
    return "\n".join(p)


for name, flag in (("cover", True), ("cover_notitle", False)):
    (OUT / f"{name}.svg").write_text(build(flag), encoding="utf-8", newline="\n")
    print("wrote", OUT / f"{name}.svg")
