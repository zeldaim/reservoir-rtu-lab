"""시험 파드 안에서 도는 작은 도구 (표준 라이브러리만). lab.py 가 ConfigMap 으로 넣는다.

  python agent.py listen 443 80 8000 ...        포트마다 TCP 로 받기만 하고 바로 닫는다 (서비스 흉내)
  python agent.py probe '[["api","10.0.0.5",8000], ...]'   동시에 TCP 연결을 시도해 결과를 JSON 한 줄로 출력
"""
import json
import socket
import sys
import threading

TIMEOUT = 3.0


def listen(ports: list[int]) -> None:
    def serve(p: int) -> None:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        s.listen(64)
        while True:
            c, _ = s.accept()
            c.close()

    for p in ports:
        threading.Thread(target=serve, args=(p,), daemon=True).start()
    print("listening", ports, flush=True)
    threading.Event().wait()


def probe(targets: list) -> None:
    res = {}

    def one(name: str, ip: str, port: int) -> None:
        try:
            with socket.create_connection((ip, port), timeout=TIMEOUT):
                res[f"{name}:{port}"] = "open"
        except socket.timeout:
            res[f"{name}:{port}"] = "timeout"           # 정책이 버림 (SYN 무응답)
        except OSError as e:
            res[f"{name}:{port}"] = f"error:{e.errno}"  # 거절 · 도달 불가 등

    ts = [threading.Thread(target=one, args=t) for t in targets]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    print(json.dumps(res, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1] == "listen":
        listen([int(x) for x in sys.argv[2:]])
    else:
        probe(json.loads(sys.stdin.read() if sys.argv[2] == "-" else sys.argv[2]))
