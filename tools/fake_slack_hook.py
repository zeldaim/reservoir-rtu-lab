"""가짜 Slack 웹훅 - 받은 POST 본문(JSON)을 한 줄씩 파일에 적고 200 을 돌려준다. 진짜 채널에 보내지 않고 알림 경로 끝까지를 시험한다.

  python tools/fake_slack_hook.py --port 8080 --out /tmp/slack_received.jsonl [--bind 0.0.0.0]

wazuh_slack.py 가 이 파일을 컨테이너에 읽기 전용으로 붙여 실행한다 (봇 컨테이너가 이름으로 닿게 0.0.0.0 에 연다 - 그 도커 망 안에서만).
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {"_raw": raw.decode("utf8", "replace")}
            with open(a.out, "a", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.time(), "path": self.path, **body}, ensure_ascii=False) + "\n")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *x):
            pass

    HTTPServer((a.bind, a.port), Hook).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
