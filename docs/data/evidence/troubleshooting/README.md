# 트러블슈팅 근거 pcap (2026-12-08, 테스트베드 라우터 캡처 - Modbus 평문, 비밀값 없음)

| 파일 | sha256 | 무엇 |
|---|---|---|
| `coil_skew_fp_1.pcap` | 84bfd7b9fae2b0be1584cc8f0b37b6dde8e11771a3cfbf693834d02cc78c90b2 | 트러블슈팅 ⑦: S6 뒤 정상 운전 중 모델 불일치 오탐. SCADA 가 FC01(코일) → FC04(레지스터) 를 따로 읽는 사이 RTU 가 급수 ↔ 배수를 바꿔 한 표본이 옛 코일 + 새 수위 변화를 가진다 |
| `coil_skew_fp_2_last_sample.pcap` | c1bfdee1c8603c7de39382d9fd5144a0f8d1b398885a238694f5249eba596388 | 첫 수정(범위 예측) 뒤에도 창의 **마지막** 표본이 어긋난 경우. 이 캡처는 실시간 경보로 격리가 걸린 뒤라 재생 결과가 오염돼 있다 - 수정(한 표본 늦게 판정)은 단위 시험 `test_model_tolerates_coil_read_one_sample_behind_the_level` 로 확인 |

수정: `testbed/router/ids.py` `_model` (867971d). 자세한 경위: `docs/archive/트러블슈팅_2026-12-08.md` C 절 ⑦, 개발 문서 3.58.4.
