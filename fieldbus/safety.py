"""안전 로직 · 인터락 · 와치독 - **구현은 firmware/rtu_py/ecu_safety.py 하나뿐이다** (PC 와 장치가 같은 파일을 쓴다). 이 파일은 그것을 불러오는 얇은 껍데기다.

설명 · 한계는 ecu_safety.py 머리말 참고. 예전의 CPython 전용(dataclass) 구현은 독립 기준값으로 fieldbus/_ref/ 에 남겨 두었다.
"""
import sys
from pathlib import Path

_FW = str(Path(__file__).resolve().parents[1] / "firmware" / "rtu_py")
if _FW not in sys.path:
    sys.path.append(_FW)

from ecu_safety import LATCHED, Limits, SafetyLogic  # noqa: E402,F401
