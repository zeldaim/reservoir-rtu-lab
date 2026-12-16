"""시험용 정수장 장치 - 데모 서버에 PLANT_TEL 사건을 30초마다 서명해서 보낸다 (시뮬레이션).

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

URL = os.environ.get("RTU_SERVER", "http://127.0.0.1:8001")
SITE, TOKEN = "site-t", "tok-plant-sim"
SECRET = os.environ.get("PLANT_SECRET", "sec-plant-sim").encode()


def main() -> None:
    seq = int(time.time() * 1000)
    while True:
        seq += 1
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
