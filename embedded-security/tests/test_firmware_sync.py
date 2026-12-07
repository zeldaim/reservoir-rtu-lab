"""C++ 펌웨어(firmware/rtu/rtu.ino)와 C 센서 가드의 연결 시험 - 복사본 일치 · 연결 지점 · (도구가 있으면) 컴파일.

한계(숨기지 않는다): 이 파일의 시험은 **정적 검사와 컴파일**이다. rtu.ino 가 실제 장치(Wokwi)에서 기존 인터락을 그대로 지키는지는 여기서 확인하지 못했다 -
사용자가 Wokwi 에서 실행해 확인해야 하고, 그 전에는 '장치에서 검증됐다'고 쓰지 않는다. 판단 로직 자체(sensor_guard.c)는 Python 구현과 공통 벡터로 동등성을 검증했다.
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ES = Path(__file__).resolve().parents[1]
ROOT = ES.parent
INO = ROOT / "firmware" / "rtu" / "rtu.ino"
sys.path.insert(0, str(ES / "tools"))

import sync_to_firmware as sync  # noqa: E402


def test_firmware_copies_equal_the_embedded_security_originals():
    for src, name in sync.FILES:
        have = (sync.DST / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        assert have == sync.expected(src), f"{name} 복사본이 원본({src})과 다르다 - python embedded-security/tools/sync_to_firmware.py"


def test_ino_preprocessor_blocks_are_balanced_and_default_is_on():
    text = INO.read_text(encoding="utf-8")
    opens = len(re.findall(r"^\s*#\s*if(def|ndef)?\b", text, re.M))
    closes = len(re.findall(r"^\s*#\s*endif\b", text, re.M))
    assert opens == closes, f"#if {opens} 개 / #endif {closes} 개"
    assert re.search(r"#ifndef USE_ECU_CORE\s*\n#define USE_ECU_CORE 1\s*\n#endif", text)      # 기본 켬, 한 줄로 끌 수 있다
    assert "#else" in text.split("#if USE_ECU_CORE", 2)[2]                                      # 기존 인라인 로직이 #else 로 남아 있다


def test_pin_ack_and_event_type_buffer_are_wired():
    text = INO.read_text(encoding="utf-8")
    assert re.search(r'logEvent\("OPEN", "pin ok"\);\s*\n#if USE_ECU_CORE\s*\n\s*ackRequested = true;', text)     # PIN 이 맞으면 위조 의심 래치 해제 요청
    assert "struct Event { uint32_t ms; char type[16];" in text                                                    # SENSOR_SUSPECT(14자)가 안 잘린다
    assert len("SENSOR_SUSPECT") < 16
    # MicroPython 판도 같은 크기로 자른다 (12-08 까지 11 이라 SENSOR_SUSPECT 가 SENSOR_SUSP 로 잘려 서버에 갔다 - 이 시험이 없어서 못 봤다)
    py = (INO.parents[1] / "rtu_py" / "logic.py").read_text(encoding="utf-8")
    m = re.search(r"^MAX_TYPE, MAX_DETAIL = (\d+), (\d+)", py, re.M)
    n = re.search(r"struct Event \{ uint32_t ms; char type\[(\d+)\]; char detail\[(\d+)\]; \}", text)
    assert m and n and (int(m[1]), int(m[2])) == (int(n[1]) - 1, int(n[2]) - 1), (m and m.groups(), n and n.groups())
    # 래치를 푸는 요청 플래그를 processTask 가 처리하고, sg_t 는 processTask 만 만진다
    assert text.count("sg_step(") == 1 and text.count("sg_operator_ack(") == 1 and "guardSg" in text


def test_ino_settings_match_the_python_firmware_config():
    """rtu.ino 의 판단 설정값이 MicroPython 제출본(config.py)과 같다 - 같은 규칙이라는 전제가 숫자로 맞다."""
    cfg = (ROOT / "firmware" / "rtu_py" / "config.py").read_text(encoding="utf-8")
    ino = INO.read_text(encoding="utf-8")
    for ino_name, py_name in (("TANK_CM", "TANK_CM"), ("LEVEL_HIGH", "LEVEL_HIGH"), ("LEVEL_LOW", "LEVEL_LOW"), ("LEVEL_HH", "LEVEL_HH"), ("JUMP_CM_PER_S", "JUMP_CM_PER_S"),
                              ("JUMP_LATCH_CM", "JUMP_LATCH_CM"), ("MOTOR_HOT_C", "MOTOR_HOT_C"), ("MOTOR_RESET_C", "MOTOR_RESET_C"), ("MOTOR_MIN_C", "MOTOR_MIN_C"),
                              ("MOTOR_MAX_C", "MOTOR_MAX_C"), ("MOTOR_DROP_C", "MOTOR_DROP_C")):
        a = re.search(rf"^{py_name}\s*=\s*(-?[0-9.]+)", cfg, re.M)
        b = re.search(rf"\b{ino_name}\s*=\s*(-?[0-9.]+)", ino)
        assert a and b, ino_name
        assert float(a.group(1)) == float(b.group(1)), f"{ino_name}: Python {a.group(1)} / rtu.ino {b.group(1)}"
    assert re.search(r"^JUMP_WINDOW_MS\s*=\s*10000", cfg, re.M) and re.search(r"JUMP_WINDOW_MS\s*=\s*10000", ino)


def test_sensor_guard_defaults_match_the_python_config():
    """C 기본값(sg_config_default)이 Python config.py 와 같다 (공통 벡터가 기본값으로 돈다)."""
    cfg = (ROOT / "firmware" / "rtu_py" / "config.py").read_text(encoding="utf-8")
    c = (ES / "src" / "sensor_guard.c").read_text(encoding="utf-8")
    pairs = {"tank_cm": "TANK_CM", "level_high": "LEVEL_HIGH", "level_low": "LEVEL_LOW", "level_hh": "LEVEL_HH", "jump_cm_per_s": "JUMP_CM_PER_S", "jump_window_ms": "JUMP_WINDOW_MS",
             "jump_latch_cm": "JUMP_LATCH_CM", "level_freeze_ms": "LEVEL_FREEZE_MS", "motor_min_c": "MOTOR_MIN_C", "motor_max_c": "MOTOR_MAX_C", "motor_drop_c": "MOTOR_DROP_C",
             "motor_hot_c": "MOTOR_HOT_C", "motor_reset_c": "MOTOR_RESET_C", "level_median_n": "LEVEL_MEDIAN_N"}
    for cname, pyname in pairs.items():
        a = re.search(rf"^{pyname}\s*=\s*(-?[0-9.]+)", cfg, re.M)
        b = re.search(rf"c->{cname}\s*=\s*(-?[0-9.]+);", c)
        assert a and b, cname
        assert float(a.group(1)) == float(b.group(1)), f"{cname}: Python {a.group(1)} / C {b.group(1)}"


def _arduino_ready():
    if not shutil.which("arduino-cli"):
        return False
    r = subprocess.run(["arduino-cli", "core", "list"], capture_output=True, text=True)
    return "esp32:esp32" in r.stdout


@pytest.mark.parametrize("flag", ["", "-DUSE_ECU_CORE=0"], ids=["core_on", "core_off"])
def test_rtu_ino_compiles_for_esp32(tmp_path, flag):
    """arduino-cli + ESP32 코어가 있을 때만 (이 PC 에서는 WSL Ubuntu 에서 확인했다). CI 에는 없다."""
    if sys.platform == "win32":
        pytest.skip("Windows 스마트 앱 컨트롤이 xtensa 링커(collect2.exe)를 막는다 - WSL(리눅스)에서 확인한다 (docs/개발문서_필드버스.md)")
    if not _arduino_ready():
        pytest.skip("arduino-cli / esp32 코어가 없다")
    dst = tmp_path / "rtu"
    shutil.copytree(INO.parent, dst, ignore=shutil.ignore_patterns("secrets.h"))
    r = subprocess.run(["arduino-cli", "compile", "--fqbn", "esp32:esp32:esp32", "--build-property", f"build.extra_flags=-DESP32 {flag}", str(dst)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
