# Renode 스파이크 - 에뮬레이트된 STM32 의 CAN 이 우리 IDS 까지 오는가 (2026-12-03)

**이것은 우리가 만든 펌웨어가 아니다.** Antmicro 가 공개한 Zephyr CAN 샘플 바이너리(실행할 때 dl.antmicro.com 에서 받아 에뮬레이터 안에서만 돌린다, 해시로 고정하지 않았다)를
Renode 의 STM32H753(Nucleo) 모델에서 돌려, **MCU 에뮬레이션 + SocketCAN 브리지 + 우리 CAN-IDS** 가 이어지는지만 확인한 것이다.

- 환경: WSL2 Ubuntu 26.04 (`setup_wsl.sh` 로 Renode v1.17.1 과 `gcc-arm-none-eabi` 설치), `vcan0` (MTU 72)
- 실행: `sh hw/renode/run_spike.sh` (우리 `fieldbus.socketcan_demo` IDS 를 띄우고 Renode 를 20초 돌린다)
- 결과: 에뮬레이트된 FDCAN1 이 ID 0x001, 8바이트(F0..F7) 프레임을 20초에 17개 내보냈고(`candump vcan0` 로 확인), 우리 IDS 가 `CAN_ID_UNKNOWN id 0x1` 으로 판정했다.
- 확인하지 않은 것: 우리 ECU 로직의 C 이식(없음), 에뮬레이션과 실제 STM32 의 차이(주변장치 모델이 일부 미구현이라는 Renode 경고가 많이 나온다), ESP32 지원(Renode 의 CPU 플랫폼 목록에 ESP32 가 없다).
- 이 스크립트는 자동 시험이 아니다 (WSL · 네트워크 · 외부 바이너리 필요). CI 에 넣지 않았다.
