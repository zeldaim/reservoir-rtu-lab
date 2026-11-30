# 참고한 외부 프로젝트

아래 두 프로젝트는 MIT 라이선스다. **코드를 복사하지 않았고**, 공개된 설명에서 얻은 규칙(아이디어)을 이 레포의 구조(`firmware/rtu_py/logic.py`)에 맞게 다시 구현했다.
라이선스 고지는 출처를 밝히는 의미로 둔다.

| 프로젝트 | 라이선스 | 가져온 아이디어 | 이 레포에서의 위치 |
|---|---|---|---|
| Samarth030312/arduino-water-level-control-lab | MIT | 펌프 보호 가드(최소 on/off · 최대 가동 시간 · 시간당 시작 횟수 · 건식 운전), 초음파 중앙값 필터 | `config.PUMP_*`, `config.LEVEL_MEDIAN_N`, `Process._pump_guard` |
| DaniduZe/Smart-Water-Tank | MIT | N회 연속 확인 디바운스 (경보가 한 번의 튀는 값으로 울리지 않게) | `config.ALARM_CONFIRM_N` |

가져오지 않은 것: 대시보드(React · MQTT), 3D 탱크 화면, Torricelli 배수 모델, ESTIMATED/MEASURED 표기. 필요하면 별도 작업으로 한다.
