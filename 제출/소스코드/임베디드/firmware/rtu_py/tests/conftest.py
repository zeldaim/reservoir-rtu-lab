"""시험 설정: 펌웨어 폴더와 서버 폴더를 import 경로에 넣는다 (펌웨어는 장치용 파일 이름 그대로 import 한다)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # firmware/rtu_py
sys.path.insert(0, str(ROOT / "server"))                        # server/app (서명 호환 시험용)
