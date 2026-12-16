"""시험용 정수장 장치 - 데모 서버에 PLANT_TEL 사건을 30초마다 서명해서 보낸다.

값은 실제 정수장 수질(성남정수장, K-water 공공데이터)을 한 시간씩 재생한다 - 펌웨어의 PLANT_SOURCE = "replay" 와 같은 표
(firmware/rtu_py/kwater_table.py) · 같은 간격(30초 = 실제 1시간). 표가 없으면 예전처럼 7.2 · 0.4 · 0.8 근처의 무작위 값.
실제로는 ESP32 펌웨어(firmware/rtu_py, PLANT_TEL_MS=30000)가 pH · 탁도 · 잔류염소를 같은 형식으로 보낸다.
토큰은 데모 전용 값, 비밀은 PLANT_SECRET (기본은 공개된 데모 값 - 터널로 열 때는 tunnel.ps1 이 무작위로 바꾼다).
"""
import json
import os
import random
import sys
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))
from app.security import sign  # noqa: E402

try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "firmware", "rtu_py"))
    from kwater_table import PLANT, ROWS  # noqa: E402
except ImportError:
    PLANT, ROWS = None, None
ROW_S = 30                                            # 펌웨어 PLANT_REPLAY_ROW_MS 와 같다

URL = os.environ.get("RTU_SERVER", "http://127.0.0.1:8001")
SITE, TOKEN = "site-t", "tok-plant-sim"
SECRET = os.environ.get("PLANT_SECRET", "sec-plant-sim").encode()


def main() -> None:
    seq = int(time.time() * 1000)
    print(f"값: {PLANT} 실제 수질 {len(ROWS)}시간 재생" if ROWS else "값: 무작위 (재생 표 없음)", flush=True)
    while True:
        # 일련번호는 시각(ms)보다 작아지지 않게: 키를 훔친 위조 사건이 큰 번호를 쓰고 나면, 1씩 올리던 진짜 장치는 영영 '재전송' 으로 거부됐다
        seq = max(seq + 1, int(time.time() * 1000))
        if ROWS:
            ph, ntu, cl = ROWS[int(time.time() // ROW_S) % len(ROWS)]
            detail = f"ph={ph / 100:.2f} ntu={ntu / 1000:.3f} cl={cl / 100:.2f}"
        else:
            detail = (f"ph={7.2 + random.uniform(-0.05, 0.05):.2f} ntu={0.4 + random.uniform(-0.03, 0.03):.3f} "
                      f"cl={0.8 + random.uniform(-0.02, 0.02):.2f}")
        body = json.dumps({"events": [{"t": int(time.time()), "type": "PLANT_TEL", "detail": detail}]}).encode()
        ts = int(time.time())
        req = urllib.request.Request(f"{URL}/api/v1/sites/{SITE}/events", data=body, method="POST", headers={
            "Authorization": f"Bearer {TOKEN}", "X-Timestamp": str(ts), "X-Seq": str(seq),
            "X-Signature": sign(SECRET, ts, seq, body), "Content-Type": "application/json"})
        try:
            print(urllib.request.urlopen(req, timeout=10).status, detail, flush=True)
        except Exception as e:                       # 서버가 아직 안 떴으면 다음 차례에 다시
            print("보내기 실패:", type(e).__name__, flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
