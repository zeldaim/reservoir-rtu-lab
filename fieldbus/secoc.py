"""CAN 메시지 인증 (E1) - **구현은 firmware/rtu_py/ecu_secoc.py 하나뿐이다** (PC 와 장치가 같은 파일을 쓴다). 이 파일은 그것을 불러오는 얇은 껍데기다.

설명 · 한계는 ecu_secoc.py 머리말 참고. 예전의 CPython 전용 구현은 독립 기준값으로 fieldbus/_ref/ 에 남겨 두었다 (시험에서 공유 구현과 비교한다).
"""
import sys
from pathlib import Path

_FW = str(Path(__file__).resolve().parents[1] / "firmware" / "rtu_py")
if _FW not in sys.path:
    sys.path.append(_FW)                     # 끝에 붙인다: ecu_secoc · ecu_safety · sign 이름만 쓰므로 다른 모듈을 가리지 않는다

from ecu_secoc import MAC_LEN, MAX_JUMP, TAIL, Receiver, Sender, mac_ok, sign, split  # noqa: E402,F401
