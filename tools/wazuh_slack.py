"""알림 전달 확인: 탐지 로그 → 진짜 Wazuh 매니저(우리 룰) → alerts.json → ZenSOC 봇 → Slack 웹훅(HTTP POST).

ZenSOC 봇은 별도 공개 레포 zeldaim/wazuh-slack-alertbot 의 것을 그대로 쓴다 (이미지 zensoc/bot:dev, 레포의
`docker compose -f wazuh_lab/docker-compose.yml build bot` 으로 만든다). 이 레포에는 봇 코드를 복사하지 않는다.
웹훅은 진짜 Slack 대신 가짜 웹훅(tools/fake_slack_hook.py)이 받는다 - 봇에게는 똑같은 HTTP 주소다.

  python tools/wazuh_slack.py            (Docker 필요. 이미지: zensoc/wazuh-manager:4.14.10 · zensoc/bot:dev · python:3.12-slim)

확인하는 것
  1) 샘플 25줄(룰마다 1줄) → 우리 룰 알럿 25개
  2) 레벨 7 이상 알럿은 룰마다 Slack 메시지 1개(룰 ID 가 본문에 있음), 레벨 7 미만은 보내지 않음 (봇의 기준)
  3) 알림 피로 억제: 같은 룰 5번 → 즉시 메시지 1개 + 60초 창이 끝나면 '요약' 1개(발생 5회)
한계: 매니저 안 localfile 수집이다(에이전트 전송 아님). 진짜 Slack 채널 전송은 사용자가 웹훅을 만들어 SLACK_WEBHOOK 으로 바꾸면 된다.
      봇의 엔트로피 ML 은 SSH 경보(출발 IP · 계정)용이라 RTU 알럿에는 동작할 거리가 없다 - 여기서는 룰 알림만 본다.
"""
import json
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wazuh_manager import ROOT, ours, prepare, sh  # noqa: E402

P = "rtuslack"
MGR, BOT, HOOK = f"{P}-mgr", f"{P}-bot", f"{P}-hook"
MGR_IMG, BOT_IMG = "zensoc/wazuh-manager:4.14.10", "zensoc/bot:dev"
BOT_MIN_LEVEL = 7                       # ZenSOC slack_alert.py: 룰 알림은 레벨 7 이상만
REPEAT_RULE = 100101                    # 피로 억제 확인에 쓸 룰 (MODBUS_UNAUTH_WRITE)


def cleanup() -> None:
    sh("docker", "rm", "-f", MGR, BOT, HOOK)
    sh("docker", "volume", "rm", f"{P}-alerts")
    sh("docker", "network", "rm", P)


def received() -> list[dict]:
    out = sh("docker", "exec", HOOK, "sh", "-c", "cat /tmp/recv.jsonl 2>/dev/null")
    return [json.loads(x) for x in out.splitlines() if x.strip()]


def feed(tmp: Path, lines: list[dict], name: str) -> None:
    (tmp / name).write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lines), encoding="utf8", newline="\n")
    sh("docker", "cp", str(tmp / name), f"{MGR}:/tmp/{name}")
    sh("docker", "exec", MGR, "sh", "-c", f"cat /tmp/{name} >> /var/log/rtu/detections.json")


def wait_for(cond, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(2)
    return cond()


def rule_ids(msgs: list[dict]) -> list[int]:
    return [int(m.group(1)) for x in msgs if (m := re.search(r"\(`(\d+)`\)", x.get("text", "")))]


def read_webhook(env_file: str) -> str:
    """.env 에서 SLACK_WEBHOOK 값만 읽는다 (줄 끝 CR · BOM 제거). 값은 출력하지 않는다."""
    for line in Path(env_file).read_text(encoding="utf-8-sig").splitlines():
        if line.strip().startswith("SLACK_WEBHOOK="):
            v = line.split("=", 1)[1].strip().strip('"').strip("'")
            if re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+", v):
                return v
    raise SystemExit(f"{env_file} 에 올바른 SLACK_WEBHOOK 이 없다")


def real(env_file: str) -> int:
    """진짜 Slack 채널로 보낸다. 채널을 어지럽히지 않게 샘플 3줄만: 레벨 12 · 10 (보냄) + 레벨 6 (안 보냄) -> 메시지 2개.
    웹훅 주소는 명령줄 · 출력에 나오지 않는다 (docker 에 -e 이름만 주고 값은 이 프로세스의 환경으로 넘긴다)."""
    import os
    import subprocess
    hook_env = dict(os.environ, MSYS_NO_PATHCONV="1", SLACK_WEBHOOK=read_webhook(env_file))
    pick = {100101: None, 100100: None, 100115: None}
    for s in (json.loads(x) for x in (ROOT / "wazuh/samples/rtu_samples.jsonl").read_text(encoding="utf8").splitlines() if x.strip()):
        if s["expect_rule"] in pick:
            pick[s["expect_rule"]] = s["log"]
    tmp = Path(tempfile.mkdtemp())
    cleanup()
    try:
        sh("docker", "network", "create", P)
        sh("docker", "run", "-d", "--name", MGR, "--network", P, "--memory", "1g", "-v", f"{P}-alerts:/var/ossec/logs/alerts", MGR_IMG)
        conf = prepare(MGR, tmp)
        # 진짜 웹훅이라 인터넷으로 나가야 한다 (봇만). 하드닝은 같다.
        subprocess.run(["docker", "run", "-d", "--name", BOT, "--network", P, "--memory", "256m",
                        "-v", f"{P}-alerts:/var/ossec/logs/alerts:ro", "--group-add", "999", "--read-only", "--tmpfs", "/tmp",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                        "-e", "SLACK_WEBHOOK", "-e", "METRICS_ADDR=", "-e", "ZEN_OUTBOX=/tmp/outbox.jsonl", "-e", "ENTROPY_LOG=/tmp/entropy.jsonl",
                        BOT_IMG, "python", "slack_alert.py", "/var/ossec/logs/alerts/alerts.json", "--wait"],
                       env=hook_env, capture_output=True, check=True)
        time.sleep(8)
        if "웹훅 있음" not in sh("docker", "logs", BOT):
            print("봇이 웹훅을 못 받았다:", sh("docker", "logs", BOT)[-300:])
            return 1
        feed(tmp, list(pick.values()), "real.json")
        wait_for(lambda: len(ours(sh("docker", "exec", MGR, "cat", "/var/ossec/logs/alerts/alerts.json"))) >= 3, 90)
        time.sleep(8)
        out = [json.loads(x) for x in sh("docker", "exec", BOT, "sh", "-c", "cat /tmp/outbox.jsonl 2>/dev/null").splitlines() if x.strip()]
        fails = [x for x in sh("docker", "logs", BOT).splitlines() if "실패" in x]
        ids = sorted(rule_ids(out))
        ok = conf == "1" and ids == [100100, 100101] and all(not x["dry_run"] for x in out) and not fails
        print(f"진짜 Slack 전송: 알럿 3 -> 보낸 메시지 {len(out)}개 (룰 {ids}, DRY RUN 아님: {all(not x['dry_run'] for x in out)}) · 전송 실패 {len(fails)}건: {ok}")
        if fails:
            # 내용은 출력하지 않는다: requests 예외 문자열에는 웹훅 경로(비밀값)가 들어갈 수 있다
            print("   실패 로그는 봇 컨테이너에만 있다 (웹훅 경로가 들어 있을 수 있어 출력 안 함). 상태 코드 줄:",
                  [re.sub(r"https?://\S+", "<webhook>", x)[:60] for x in fails if "전송 실패 " in x and "://" not in x][:2])
        print("  Slack 채널에 RTU-002(레벨 12) · RTU-001(레벨 10) 메시지 2개가 왔는지 눈으로 확인할 것")
        return 0 if ok else 1
    finally:
        cleanup()


def main() -> int:
    if "--real" in sys.argv:
        return real(sys.argv[sys.argv.index("--real") + 1])
    for img in (MGR_IMG, BOT_IMG, "python:3.12-slim"):
        if sh("docker", "image", "inspect", "-f", "ok", img).strip() != "ok":
            print(f"이미지 없음: {img} (ZenSOC 레포에서 docker compose -f wazuh_lab/docker-compose.yml build)")
            return 2
    samples = [json.loads(x) for x in (ROOT / "wazuh/samples/rtu_samples.jsonl").read_text(encoding="utf8").splitlines() if x.strip()]
    tmp = Path(tempfile.mkdtemp())
    cleanup()
    try:
        sh("docker", "network", "create", P)
        sh("docker", "run", "-d", "--name", MGR, "--network", P, "--memory", "1g", "-v", f"{P}-alerts:/var/ossec/logs/alerts", MGR_IMG)
        sh("docker", "run", "-d", "--name", HOOK, "--network", P, "--memory", "64m", "-v", f"{ROOT / 'tools'}:/t:ro",
           "python:3.12-slim", "python", "/t/fake_slack_hook.py", "--bind", "0.0.0.0", "--port", "8080", "--out", "/tmp/recv.jsonl")
        conf = prepare(MGR, tmp)
        # 봇: ZenSOC wazuh_lab 과 같은 하드닝 (wazuh 그룹으로 읽기만 · 읽기 전용 루트 · 권한 전부 버림)
        sh("docker", "run", "-d", "--name", BOT, "--network", P, "--memory", "256m",
           "-v", f"{P}-alerts:/var/ossec/logs/alerts:ro", "--group-add", "999", "--read-only", "--tmpfs", "/tmp",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "-e", f"SLACK_WEBHOOK=http://{HOOK}:8080/hook", "-e", "METRICS_ADDR=",
           "-e", "ZEN_OUTBOX=/tmp/outbox.jsonl", "-e", "ENTROPY_LOG=/tmp/entropy.jsonl",
           BOT_IMG, "python", "slack_alert.py", "/var/ossec/logs/alerts/alerts.json", "--wait")
        time.sleep(8)                                       # 봇이 파일 끝으로 이동한 뒤에 넣어야 이번 알럿만 본다
        if "ZenSOC 시작" not in sh("docker", "logs", BOT):
            print("봇이 시작하지 않았다:", sh("docker", "logs", BOT)[-500:])
            return 1

        # 1) 2) 룰마다 1줄
        feed(tmp, [s["log"] for s in samples], "samples.json")
        wait_for(lambda: len(ours(sh("docker", "exec", MGR, "cat", "/var/ossec/logs/alerts/alerts.json"))) >= len(samples), 90)
        time.sleep(5)                                       # 알럿이 다 생긴 뒤 봇이 보내는 시간
        alerts = ours(sh("docker", "exec", MGR, "cat", "/var/ossec/logs/alerts/alerts.json"))
        msgs = received()
        level = {int(a["rule"]["id"]): int(a["rule"]["level"]) for a in alerts}
        want = sorted(r for r, lv in level.items() if lv >= BOT_MIN_LEVEL)
        got = sorted(rule_ids(msgs))
        quiet = sorted(r for r, lv in level.items() if lv < BOT_MIN_LEVEL)
        ok1 = conf == "1" and len(alerts) == len(samples) and sorted(level) == sorted(s["expect_rule"] for s in samples)
        ok2 = got == want and not set(got) & set(quiet)
        print(f"localfile {conf}곳 | 샘플 {len(samples)}줄 -> 우리 룰 알럿 {len(alerts)}개 | 룰 일치 {ok1}")
        print(f"Slack 메시지 {len(msgs)}개 | 레벨 {BOT_MIN_LEVEL} 이상 룰 {len(want)}개 = 메시지 룰 {len(got)}개: {ok2} | 보내지 않은 룰(레벨<{BOT_MIN_LEVEL}): {quiet}")

        # 3) 같은 룰 5번 -> 즉시 1개 + 창 끝나면 요약 1개.
        # 고정 대기는 쓰지 않는다: Wazuh 가 로그를 읽어 알럿을 만드는 지연이 매번 달라서(수 초 ~ 20초 이상) 처음엔 결과가 실행마다 달랐다.
        # 앞 단계 메시지 중 마지막 것을 받은 시각 + 창(60초) + 여유가 지나야 이전 창이 확실히 끝난다.
        last = max(x["t"] for x in received())
        while time.time() - last < 60 + 10:      # 호스트와 컨테이너 시계는 같은 커널(Docker Desktop VM)이라 비교할 수 있다
            time.sleep(2)
        before = len(received())
        rep = next(s["log"] for s in samples if s["expect_rule"] == REPEAT_RULE)
        feed(tmp, [rep] * 5, "repeat.json")
        wait_for(lambda: len(received()) > before, 60)
        first = received()[before:]
        # 봇은 경보가 없을 때 1초마다 지난 창을 정리하며 요약을 보낸다 - 첫 메시지 + 60초 뒤. 넉넉히 90초까지 기다린다
        wait_for(lambda: any("요약" in x["text"] for x in received()[before:]), 90)
        time.sleep(3)                                       # 요약 뒤에 엉뚱한 메시지가 더 오지 않는지 잠깐 본다
        new = received()[before:]
        imm = [x for x in new if "요약" not in x["text"] and f"`{REPEAT_RULE}`" in x["text"]]
        summ = [x for x in new if "요약" in x["text"] and f"`{REPEAT_RULE}`" in x["text"]]
        count = re.search(r"발생 횟수:\* (\d+)", summ[0]["text"]).group(1) if summ else None
        gap = round(summ[0]["t"] - imm[0]["t"]) if imm and summ else None
        ok3 = len(first) == 1 and len(imm) == 1 and len(summ) == 1 and count == "5" and len(new) == 2
        print(f"같은 룰 5번 -> 즉시 {len(imm)}개 · 요약 {len(summ)}개(발생 {count}회, 즉시 메시지 {gap}초 뒤) · 그 밖 {len(new) - len(imm) - len(summ)}개: {ok3}")
        if not ok3:
            rep_alerts = [a for a in ours(sh("docker", "exec", MGR, "cat", "/var/ossec/logs/alerts/alerts.json")) if int(a["rule"]["id"]) == REPEAT_RULE]
            print(f"  매니저의 {REPEAT_RULE} 알럿 {len(rep_alerts)}개 (첫 단계 1 + 반복 5 = 6 이어야 함)")
            for x in new:
                print("  받은 것:", round(x["t"] - new[0]["t"], 1), "초", json.dumps(x["text"][:90], ensure_ascii=False))
            print("  봇 로그 끝:", sh("docker", "logs", "--tail", "15", BOT))
        if msgs:
            print("메시지 예:", json.dumps(msgs[0]["text"], ensure_ascii=False))
        if summ:
            print("요약 예:", json.dumps(summ[0]["text"], ensure_ascii=False))
        bot_err = [x for x in sh("docker", "logs", BOT).splitlines() if "실패" in x]
        if bot_err:
            print("봇 전송 실패 로그:", bot_err[:3])
        return 0 if ok1 and ok2 and ok3 and not bot_err else 1
    finally:
        if "--keep" not in sys.argv:
            cleanup()


if __name__ == "__main__":
    sys.exit(main())
