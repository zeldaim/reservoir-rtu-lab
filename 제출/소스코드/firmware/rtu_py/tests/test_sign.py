"""서명 시험 - 표준 라이브러리 hmac 과 같은 값인지, 그리고 서버의 실제 검증 함수가 받아 주는지."""
import hashlib
import hmac as std_hmac
import json
import time
from pathlib import Path

import pytest

import sign


def test_hmac_matches_stdlib_for_various_keys_and_messages():
    for key in (b"k", b"secret-" * 5, b"x" * 64, b"y" * 65, b"z" * 200):
        for msg in (b"", b"abc", b"\n" * 3, bytes(range(256)) * 3):
            assert sign.hmac_sha256_hex(key, msg) == std_hmac.new(key, msg, hashlib.sha256).hexdigest()


def test_hmac_accepts_str():
    assert sign.hmac_sha256_hex("k", "m") == std_hmac.new(b"k", b"m", hashlib.sha256).hexdigest()


def test_build_body_converts_event_time_to_unix_seconds():
    body = sign.build_body([(10_000, "FAIL", "1/5 in 60s"), (13_500, "LOCKOUT", "#1 30s")], now_s=1_800_000_000, now_ms=15_000)
    d = json.loads(body)
    assert d["events"][0] == {"t": 1_800_000_000 - 5, "type": "FAIL", "detail": "1/5 in 60s"}
    assert d["events"][1]["t"] == 1_800_000_000 - 1            # (15000-13500)//1000 = 1


@pytest.mark.skipif(not (Path(__file__).resolve().parents[3] / "server" / "app" / "security.py").is_file(),
                    reason="서버 코드 없음 (제출용 묶음은 임베디드만) - 저장소 CI 에서 대조")
def test_server_verify_accepts_device_signature():
    """이 장치 코드가 만든 요청을 서버의 진짜 verify() 가 통과시키는지 (장치-서버 계약 시험)."""
    from app.security import AuthError, Device, verify
    dev = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
    body = sign.build_body([(1000, "OPEN", "pin ok")], now_s=int(time.time()), now_ms=2000)
    ts, seq = int(time.time()), int(time.time() * 1000)
    headers = {"authorization": "Bearer tok-a1", "x-timestamp": str(ts), "x-seq": str(seq),
               "x-signature": sign.sign_request(b"secret-a1", ts, seq, body)}
    assert verify({"tok-a1": dev}, {}, "site-a", headers, body).device_id == "rtu-a1"
    # 본문을 한 글자라도 바꾸면 거부된다
    with pytest.raises(AuthError) as e:
        verify({"tok-a1": dev}, {}, "site-a", headers, body.replace(b"OPEN", b"OPEM"))
    assert e.value.reason == "bad_signature"
    # 같은 일련번호를 다시 쓰면 거부된다 (다시 보내기 공격 차단)
    with pytest.raises(AuthError) as e:
        verify({"tok-a1": dev}, {"rtu-a1": seq}, "site-a", headers, body)
    assert e.value.reason == "replayed_seq"
