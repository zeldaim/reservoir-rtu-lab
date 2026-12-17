"""정수장 레지스터 지도 - 센서 태그 <-> Modbus 레지스터 (단위 번호 1). RTU/PLC 가 센서 값을 정수로 내보내는 방식 그대로다.

입력 레지스터 FC04 (읽기 전용, 센서 공학값 x 배율을 정수로):  주소 0~18 = 센서 19개, 19 = 상태 비트
상태 비트(주소 19): 1 원수 펌프 A 가동 · 2 원수 펌프 B 가동 · 4 약품 투입 수동 덮어쓰기 중
홀딩 레지스터 FC03/06 (읽기 쓰기 - 운전 설정값):  0 pH 목표 x100 · 1 염소 목표 x100 · 2 응집제 배율 x100 ·
   3 석회 투입 덮어쓰기 x100 · 4 응집제 투입 덮어쓰기 x100 · 5 염소 투입 덮어쓰기 x100   (65535 = 덮어쓰기 없음 = 자동)
코일 FC01: 0 원수 펌프 A 가동

**의도된 취약점(시험용):** Modbus 에는 인증이 없어서 홀딩 레지스터 쓰기(특히 석회 · 응집제 덮어쓰기)가 누구에게나 열려 있다.
이것이 올즈마형 약품 과투입 시나리오의 공격면이다. 보호는 사이드카(modbus/sidecar_proxy.py) 정책이 한다.
"""
# (태그, 설명, 단위, 배율)
INPUTS = [
    ("LT-101", "취수 우물 수위", "m", 100), ("FT-101", "원수 유량", "m3/h", 10), ("AIT-101", "원수 탁도", "NTU", 100),
    ("AIT-102", "원수 pH", "pH", 100), ("PIT-101", "원수 펌프 토출 압력", "bar", 100), ("AIT-301", "혼화 후 pH", "pH", 100),
    ("AIT-501", "침전지 출구 탁도", "NTU", 100), ("LT-601", "여과 급수조 수위", "m", 100), ("PIT-701", "모래 여과기 압력", "bar", 100),
    ("PIT-702", "활성탄 여과기 압력", "bar", 100), ("AIT-801", "여과수 탁도", "NTU", 1000), ("LT-801", "정수지 수위", "m", 100),
    ("AIT-802", "정수 pH", "pH", 100), ("AIT-803", "잔류염소", "mg/L", 100), ("FT-1001", "송수 유량", "m3/h", 10),
    ("PIT-1001", "송수 압력", "bar", 100), ("DP-201", "응집제 투입", "mg/L", 100), ("DP-202", "염소 투입", "mg/L", 100),
    ("DP-203", "석회 투입", "mg/L", 100),
]
STATUS_ADDR = len(INPUTS)                      # 19
HOLDING = ["ph_setpoint", "cl_setpoint", "alum_ff", "lime_override", "alum_override", "cl_override"]
HOLDING_SCALE = 100
NONE = 65535                                   # 덮어쓰기 없음 (자동)
DEFAULT_HOLDING = [720, 80, 100, NONE, NONE, NONE]


def encode_inputs(sensors: dict, status: int) -> list[int]:
    out = []
    for tag, _desc, _unit, scale in INPUTS:
        out.append(max(0, min(65534, int(round(sensors[tag] * scale)))))
    out.append(status)
    return out


def decode_inputs(regs: list[int]) -> dict:
    d = {tag: regs[i] / scale for i, (tag, _desc, _unit, scale) in enumerate(INPUTS)}
    d["status"] = regs[STATUS_ADDR]
    return d
