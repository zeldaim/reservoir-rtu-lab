#!/usr/bin/env python3
"""통합 관제 앱 데모 패키지(zip) 만들기 - 부가 제출물 · 다른 PC 배포용.

  python tools/build_demo_package.py 제출/부가_통합관제앱/통합관제앱_패키지.zip

- 커밋된 상태(HEAD)에서 데모에 필요한 폴더만 꺼낸다(작업 중인 파일 · .env · 비밀 파일은 들어가지 않는다).
- 시험 파일은 뺀다(실행에 필요 없음).
- 저장소 주소 · 사용자 이름은 소스코드 모음과 같은 규칙으로 가린다(collect_submission_code.MASK) - 제출물에는 저장소 주소를 넣지 않는다.
- 끝에 가린 말이 남았는지 다시 찾아 하나라도 있으면 실패한다.
압축을 푼 폴더에서 `demo/start.cmd` (또는 `cd demo && docker compose up -d --build`) 로 실행한다.
"""
from __future__ import annotations

import ast
import fnmatch
import io
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATHS = ["demo", "server", "testbed", "modbus", "plant", "fieldbus", "monitoring", "firmware/rtu_py",
         "smartgrid/plant_bridge.py", "smartgrid/mqtt_exporter.py", "smartgrid/mosquitto_acl",
         "제출/부가_통합관제앱/img", "adapter", "docs/실제연결_단계.md"]   # demo/README.md 의 화면 그림 (같은 상대 경로로 넣어 압축 안에서도 링크가 산다, 12-17)   # 데모 MQTT 경로 (12-17)   # demo/docker-compose.yml 이 쓰는 것
EXCLUDE = ["*/tests/*", "*/test_*.py", "*/__pycache__/*", "*.pyc", "server/.env", "*/secrets.h", "*/secrets.py",
           "testbed/plc/*", "*.pcap", "*.mp4"]
TOP = "rtu-control-app"                                       # 압축 안 최상위 폴더 이름 (저장소 이름을 쓰지 않는다)
TEXT = {".py", ".md", ".yml", ".yaml", ".json", ".txt", ".cmd", ".ps1", ".sh", ".conf", ".nft", ".html", ".js", ".css", ".lock", "", ".cfg", ".toml", ".ini"}

sys.path.insert(0, str(ROOT / "tools"))


def mask_rules() -> list[tuple[str, str]]:
    src = (ROOT / "tools" / "collect_submission_code.py").read_text(encoding="utf-8")
    m = re.search(r"^MASK = (\[.*?\])\n", src, re.S | re.M)
    return ast.literal_eval(m.group(1))                      # 같은 규칙을 그대로 - 값(목록 · 문자열)만 읽고 코드는 실행하지 않는다


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "통합관제앱_패키지.zip").resolve()
    mask = mask_rules()
    raw = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", "HEAD", *PATHS], check=True, capture_output=True).stdout
    leftovers, n = [], 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for m in tar.getmembers():
            if not m.isfile() or any(fnmatch.fnmatch(m.name, p) for p in EXCLUDE):
                continue
            data = tar.extractfile(m).read()
            if Path(m.name).suffix.lower() in TEXT:
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
                if text is not None:
                    for a, b in mask:
                        text = text.replace(a, b)
                    low = text.lower()
                    if "github.com/zeldaim" in low or "zeldaim" in low or "reservoir-rtu-lab" in low:
                        leftovers.append(m.name)
                    data = text.encode("utf-8")
            info = zipfile.ZipInfo(f"{TOP}/{m.name}", date_time=(2026, 12, 16, 0, 0, 0))
            info.external_attr = (m.mode & 0o777) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
            n += 1
    if leftovers:
        out.unlink()
        print("가리지 못한 저장소 주소 · 이름이 남은 파일:", leftovers)
        return 1
    print(f"{out} · 파일 {n}개 · {out.stat().st_size / 1024 / 1024:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
