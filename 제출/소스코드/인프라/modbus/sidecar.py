"""보안 사이드카 정책 엔진 - Modbus 게이트웨이를 RTU 앞의 프로토콜 인식 사이드카(bump-in-the-wire)로 확장한다.

문서 3.11 · 3.19 · 3.21 의 한계를 메우는 것이 목적이다:
  IP 위조에 약함            -> 출발지 IP 가 아니라 **신원**(mTLS 클라이언트 인증서 CN) 으로도 허용을 판단한다 (신원 = "ip" 또는 "cn:이름")
  Modbus 에 인증 · 권한 없음 -> 역할별 허용 함수 · 쓰기 주소 · 분당 쓰기 횟수 (최소 권한: 모니터링과 제어 명령 권한을 나눈다)
  펌웨어가 안전 모드를 못 받음 -> 프록시가 집행하므로 펌웨어를 고치지 않아도 된다 (기존 gateway.py 의 차단 · 안전 모드와 함께)
  요청 통계만으로는 못 보는 위험 -> **공정 안전 범위 검사**: 허용된 신원이 보낸 명령이라도 지금 수위와 맞지 않으면 거부
                                  (예: 넘치기 직전에 밸브를 닫거나 펌프를 켜는 명령). 요청과 공정 상태를 함께 보는 위치라 가능하다.

이 모듈은 순수 로직이다 (네트워크 · pymodbus 를 모른다). 시각과 수위를 받아서 판정하므로 시험하기 쉽다.
정책 파일 예시: modbus/sidecar_policy.example.json.  정책이 없으면 gateway.py 는 예전 동작(허용 IP 목록)을 그대로 쓴다.
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

RATE_WINDOW_S = 60.0
# 레지스터 지도(modbus/gateway.py): 코일 0 = 밸브(1=열림), 코일 1 = 펌프(1=켜짐)
COIL_VALVE, COIL_PUMP = 0, 1
DEFAULT_ENVELOPE = {"LL": 20, "LOW": 50, "HIGH": 170, "HH": 190}      # 펌웨어 config.py 의 수위 기준과 같은 값


def ident_keys(ip: str, cn: str | None) -> list[str]:
    """신원 후보 목록. 인증서 신원(cn:)이 있으면 IP 보다 먼저 본다 - IP 는 위조될 수 있다."""
    return ([f"cn:{cn}"] if cn else []) + [ip]


class SidecarPolicy:
    def __init__(self, cfg: dict):
        self.roles: dict[str, dict] = cfg.get("roles", {})
        self.order = list(self.roles)                                   # 위에 적은 역할이 먼저 맞는다 ("*" 는 마지막에 둔다)
        self.env = {**DEFAULT_ENVELOPE, **cfg.get("envelope", {})}
        # 레지스터 쓰기 값 범위 (FC06 · FC16): {"주소": [최소, 최대]} 정수 레지스터 값 기준. 설정값이 물리적으로 말이 되는 범위를 벗어나면 거부한다
        self.reg_limits = {int(k): tuple(v) for k, v in cfg.get("reg_limits", {}).items()}
        self.writes: dict[str, collections.deque] = {}

    @classmethod
    def load(cls, path: str | Path) -> "SidecarPolicy":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def role_for(self, keys: list[str]) -> tuple[str, dict] | None:
        for name in self.order:
            match = self.roles[name].get("match", [])
            if "*" in match or any(k in match for k in keys):
                return name, self.roles[name]
        return None

    def check(self, fc: int, targets: list[tuple[int, bool | None]], keys: list[str], now: float, level: float | None,
              reg_values: list[tuple[int, int]] | None = None) -> tuple[bool, str | None, str | None]:
        """한 요청을 판정한다. targets = [(코일 주소, 쓰려는 값 또는 None)]. 반환 (허용?, 거부 이유, 역할 이름).
        이유: no_role(어느 역할에도 안 맞음) · fc(허용 함수 아님) · addr(쓰기 허용 주소 아님) · rate(분당 쓰기 초과) · unsafe:<이름>(공정 안전 범위 위반)."""
        hit = self.role_for(keys)
        if hit is None:
            return False, "no_role", None
        name, role = hit
        if fc not in role.get("fc", [1, 2, 3, 4]):
            return False, "fc", name
        if fc in (1, 2, 3, 4):
            return True, None, name                                      # 읽기는 여기서 막지 않는다 (감시는 gateway.ReadWatch)
        allowed_addr = role.get("write_addr")
        if allowed_addr is not None and any(a not in allowed_addr for a, _ in targets):
            return False, "addr", name
        limit = role.get("writes_per_min")
        if limit is not None:
            q = self.writes.setdefault((name, keys[0]), collections.deque())
            while q and now - q[0] > RATE_WINDOW_S:
                q.popleft()
            if len(q) >= limit:
                return False, "rate", name
        why = self.unsafe(targets, level) if fc in (5, 15) else None      # 수위 안전 범위는 코일 쓰기(밸브 · 펌프)에만 해당한다
        if why:
            return False, f"unsafe:{why}", name
        for addr, val in (reg_values or []):
            lim = self.reg_limits.get(addr)
            if lim is not None and not (lim[0] <= val <= lim[1]):
                return False, f"unsafe:register_range@{addr}", name
        if limit is not None:
            q.append(now)                                                 # 허용된 쓰기만 횟수에 센다
        return True, None, name

    def unsafe(self, targets: list[tuple[int, bool | None]], level: float | None) -> str | None:
        """지금 수위에 비추어 위험한 명령이면 이름을 돌려준다. 수위를 모르면(서버 상태 없음) 검사하지 않는다."""
        if level is None:
            return None
        e = self.env
        for addr, val in targets:
            if val is None:
                continue
            if addr == COIL_VALVE and val and level <= e["LL"]:
                return "valve_open_at_low"            # 거의 빈 탱크의 밸브를 열면 고갈
            if addr == COIL_VALVE and not val and level >= e["HH"]:
                return "valve_close_at_overflow"      # 넘치기 직전에 밸브를 닫으면 넘침
            if addr == COIL_PUMP and val and level >= e["HH"]:
                return "pump_on_at_overflow"
            if addr == COIL_PUMP and not val and level <= e["LOW"]:
                return "pump_off_at_low"              # 낮은 수위에서 펌프를 끄면 고갈로 간다
        return None


def peer_cn(transport) -> str | None:
    """TLS 연결이면 클라이언트 인증서의 CN (mTLS 신원). TLS 가 아니거나 인증서가 없으면 None."""
    try:
        ssl_obj = transport.get_extra_info("ssl_object") if transport is not None else None
        cert = ssl_obj.getpeercert() if ssl_obj is not None else None
    except Exception:  # noqa: BLE001 - 신원을 못 읽으면 IP 만으로 판단한다 (더 약한 쪽)
        return None
    for rdn in (cert or {}).get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                return val
    return None


class Metrics:
    """Prometheus 텍스트 형식의 지표. 사이드카는 요청과 공정 상태를 함께 보는 위치라, 지표로 내보내면 접속 로그 밖의 입력(메트릭 기반 룰 · ML)이 된다."""

    def __init__(self):
        self.requests: collections.Counter = collections.Counter()      # (함수 코드)
        self.denied: collections.Counter = collections.Counter()        # (이유)
        self.level: float | None = None
        self.safe_mode = 0
        self.blocked = 0
        self.plant: dict | None = None        # 정수장 관제 모니터(plant/monitor.py)가 붙었을 때: {score, threshold, reports}

    def render(self) -> str:
        out = ["# HELP rtu_modbus_requests_total Modbus requests by function code", "# TYPE rtu_modbus_requests_total counter"]
        out += [f'rtu_modbus_requests_total{{fc="{fc}"}} {n}' for fc, n in sorted(self.requests.items())]
        out += ["# HELP rtu_modbus_denied_total Requests denied by the sidecar, by reason", "# TYPE rtu_modbus_denied_total counter"]
        out += [f'rtu_modbus_denied_total{{reason="{r}"}} {n}' for r, n in sorted(self.denied.items())]
        out += ["# TYPE rtu_level_cm gauge", f"rtu_level_cm {self.level if self.level is not None else 'NaN'}",
                "# TYPE rtu_safe_mode gauge", f"rtu_safe_mode {self.safe_mode}", "# TYPE rtu_blocked_sources gauge", f"rtu_blocked_sources {self.blocked}"]
        if self.plant is not None:
            out += ["# TYPE plant_monitor_score gauge", f"plant_monitor_score {self.plant['score']}",
                    "# TYPE plant_monitor_threshold gauge", f"plant_monitor_threshold {self.plant['threshold']}",
                    "# TYPE plant_monitor_reports_total counter", f"plant_monitor_reports_total {self.plant['reports']}"]
        return "\n".join(out) + "\n"
