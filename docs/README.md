# 문서 안내 (docs/)

무엇을 알고 싶은지에 따라 고르면 된다. 가장 자세한 원본은 **개발 문서**이고, 나머지는 목적별로 그 일부를 묶거나 측정 결과를 모은 것이다.
모든 값은 시뮬레이터 · 도커 · 합성 데이터이며 실제 시설이 아니다. (2026-12-08 정리)

> **번호가 겹친다:** `시나리오_매트릭스.md` 의 S1~S8 은 필드버스 · 장치 쪽 위협 분류이고, 런북 6절 · 개발 문서 3.58 · `data/evidence/` 의 **S1~S6 은 도커 테스트베드 시나리오**(위조 · 폴링 · 비인가 명령 · 명령 주입 · 지연 · 단절)다. 서로 다른 목록이다.

## 처음 보는 사람

| 문서 | 내용 |
|---|---|
| [../README.md](../README.md) | 프로젝트 한 장 요약 · 단계별 진행표 · 정직한 한계 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 구조와 신뢰 경계, 토폴로지 그림 전부 |
| [RESULTS.md](RESULTS.md) | 결과 요약 (짧음) |
| [STORY.md](STORY.md) | 개발 서사 - 짐작이 틀린 순간들 |

## 설계 · 구현 (원본)

| 문서 | 내용 |
|---|---|
| [개발문서_색인.md](archive/개발문서_색인.md) | **여기서 시작.** 논문식 초록 · 목적별 읽는 길 · 분야별 색인 · 절별 요약 · 키워드 역색인. 원본의 해당 절로 링크 (`python tools/make_doc_index.py` 로 재생성) |
| [개발문서_초안.md](archive/개발문서_초안.md) | **원본(줄이지 않음).** 3.1 ~ 3.63 절마다 목표 · 설계 · 구현 · 시험 · 한계. 최근: 3.56 마이크로서비스, 3.57 테스트베드 물리 · 탐지 · 런북, 3.58 2차 고도화(S1~S6 · 증거 · 반복 측정 · 실제 Wazuh), 3.62 공급망 보강 5가지(PURL · VEX · 교차검증 · 설치 전 차단 · 재검증) |
| [개발문서_필드버스.md](개발문서_필드버스.md) | 필드버스(CAN) · 하드웨어 IDS · C 안전 라이브러리 ([PDF](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/fieldbus-devdoc.pdf)) |
| [마이크로서비스_분리.md](마이크로서비스_분리.md) | 서버 9개 서비스 · NetworkPolicy · mTLS · Terraform |
| [망분리_적용_보고서.md](망분리_적용_보고서.md) | 망분리 개념 적용 (OPNsense 실측 포함) |
| [PLAN_fieldbus.md](archive/PLAN_fieldbus.md) | 필드버스 계획 (작업 전 계획서 - 결과는 필드버스 개발문서) |

## 보안 검증 · 운영

| 문서 | 내용 |
|---|---|
| [시나리오_매트릭스.md](시나리오_매트릭스.md) | 위협 모델 · 시나리오 S1~S8 · 증거 표 |
| [VALIDATION_REPORT.md](VALIDATION_REPORT.md) | 공격별 성공률 · 탐지율 · 차단 지연 · 오탐 측정 |
| [런북_장애_공격.md](런북_장애_공격.md) | 테스트베드 장애 · 공격 시나리오의 탐지 근거 · 로그 위치 · 복구 절차. 6절 = 2차 S1~S6 |
| [data/evidence/timeline.md](data/evidence/timeline.md) | **통합 사고 타임라인** (자동 생성) - 입력 · 센서 · 물리 모델 · 서버 탐지 · 대응 · RTU 보고 · 운전원 · 복구 |
| [data/measure_summary.md](data/measure_summary.md) | 5회 반복 측정: 탐지율 · 오탐 · 탐지/대응/복구 시간 |
| [검증_보고서_동등성.md](검증_보고서_동등성.md) | Python/C 동작 동등성 (공통 벡터 83개, 12-13 갱신 §8) |
| [실제연결_단계.md](실제연결_단계.md) | **실제 관제에 연결하는 4단계** (12-17) - 읽기 전용 어댑터 · 섀도 모드 · 계정/2단계 인증/역할 · 승인. 만든 것 · 측정 · 남은 것 |
| [보안보고서_CIA.md](보안보고서_CIA.md) | **보안 3원칙(기밀성 · 무결성 · 가용성)** 기준 시스템 보안 보고서. 통제 · 근거 · 남은 위험 (개발문서 제출본 부록 D 에도 수록) |
| [MEDIA.md](MEDIA.md) | 영상 · PPT · PDF 받는 곳 (GitHub Release `media-2026-12-13`) |
| [제출_보고서.md](제출_보고서.md) | **제출 보고서** - 1쪽 요약(결과 숫자 · 한계) · 본문(위협 모델 · 설계 · 평가의 순환성 · 실패 사례 · 증거 등급) · 부록 |
| [K-water_21일_재평가와_엔트로피_고찰.md](K-water_21일_재평가와_엔트로피_고찰.md) | **K-water 21일 재평가** (오탐 평균 0.05% → 3.7% → 10.1%) + 전국 데이터를 Slack 알림봇(ZenSOC) · 엔트로피에 적용한 실험과 고찰. 제출 후 추가 기록 (12-20) |
| [검증보고서_대응_2026-12-13.md](검증보고서_대응_2026-12-13.md) | **외부 비판적 검증 보고서 대응** - 지적마다 맞음/틀림 · 조치 · 증거, 자동 뮤테이션 결과 |
| [보고서_2026-12-13_필드버스_공격확장.md](보고서_2026-12-13_필드버스_공격확장.md) | 버스오프 · 사칭 · 물질수지 · ECU 별 키, 공격 실행기 5곳을 `tools/attack_suite.py` 하나로 (51/51 기대대로) |
| [보고서_2026-12-12_PLC_공급망.md](보고서_2026-12-12_PLC_공급망.md) | 현장 PLC(OpenPLC) 추가 · 공격 재생기로 7/7 측정 · 공급망 해시 고정 · PyPI 소스 감사 매일 |
| [트러블슈팅_2026-12-08.md](archive/트러블슈팅_2026-12-08.md) | 장치 → 서버 TLS 전송 문제 · 2차 시연 녹화에서 찾은 버그 3개(C절) |

## 시연 · 제출

| 문서 | 내용 |
|---|---|
| [시연_시나리오.md](시연_시나리오.md) | 전체 시연 시나리오 (시간 제한 없음) |
| [DEMO.md](DEMO.md) | 정상 → 공격 → 탐지 → 차단 → 안전 모드 시연 절차 |
| [시연영상_대본.md](시연영상_대본.md) | 시연 영상 대본 (약 9분 30초) |
| [시연영상_2차_설명.md](시연영상_2차_설명.md) | 2차 고도화 시연 영상(2분 13초) 장면표 · 말할 내용 · 한계 · 잘라 낸 것 |
| [REPLICATE.md](REPLICATE.md) | 재현 방법 |
| [../제출/](../제출/) 구현설명서 · 결과보고서 · 소스코드 | **최종 제출본 파일** (설명서 24쪽 · 결과보고서 44장 · 소스코드 모음). 원본은 아래 구현설명서.md 와 ppt/build_ppt.js |
| [../제출/구현설명서.md](../제출/구현설명서.md) | **최종 제출 문서 (2026-12-14).** 인프라 · 네트워크 · 보안 · 동작 확인/보안 체크 · 결과 · 결론 · 트러블슈팅 순서, 용어 설명 · 시연 파일 장면표 · 소스 구성 부록. PDF 는 `python tools/md_to_pdf.py 제출/구현설명서.md 제출/구현설명서.pdf` |
| [../제출/개발문서.md](../제출/개발문서.md) | **제출용 개발 문서** (장치 중심 요약, 약 3.7만 자). 확장 실험은 한 표로, 근거는 원본 절 번호로 |
| [제출_체크리스트.md](제출_체크리스트.md) | 기말 대체 과제 제출 체크리스트 |
| [ppt/](ppt/) | 발표 자료 (`build_ppt.js` 로 생성. 만든 [PPT](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-portfolio.pptx) · [PDF](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-portfolio.pdf) 는 Release 에 - [MEDIA.md](MEDIA.md)) · 표지 · 한 화면 토폴로지 그림은 `ppt/img/` (`tools/gen_ppt_cover.py` · `gen_ppt_topology.py`) |

## 작업 기록

| 문서 | 내용 |
|---|---|
| [고도화_기록.md](archive/고도화_기록.md) | 날짜별 작업 기록 (12-08 저녁: 물리 모델 · 탐지 · 런북) |
| [고도화_정리.md](고도화_정리.md) | 12-03 ~ 12-04 고도화 요약 |

## 그림 (img/)

| 그림 | 내용 | 생성 |
|---|---|---|
| `topology.png` · `topology_core.png` | 전체 인프라 ①~⑫ · 슬라이드용 ①~⑥ + ⑭ 현장 PLC (core 는 `bash tools/make_topology_png.sh topology_core 1860 935`) | `tools/gen_topology.py` → `tools/make_topology_png.sh` |
| `topology_final.png` | **최종 토폴로지** - 운영 경로 · 필드버스 · 쿠버네티스 배치 · 테스트베드 · 보증 한 장 (1920x1280) | `tools/gen_final_topology.py docs/img` → `tools/make_topology_png.sh topology_final 1920 1280` |
| `topology_k8s.png` | 쿠버네티스 서비스 · 허용 경로 14개 | `tools/gen_topology_extra.py` (gen.py 표에서) |
| `topology_device_tls.png` | 장치 → 서버 전송 경로 · 12-08 트러블슈팅 | 같음 |
| `topology_testbed.png` | 도커 테스트베드 탐지 층 · 장애/공격 시나리오 · 측정표 | 같음 (`data/testbed_scenarios.json` 에서) |
| `topology_hosts.svg` · `topology_zones.svg` · `topology_flows.svg` | 호스트 배치 · 망 구역 · 데이터 흐름 | 손으로 그림 |

PNG 다시 만들기: `python tools/gen_topology.py && python tools/gen_topology_extra.py`, 그다음 `bash tools/make_topology_png.sh` (전체) · `bash tools/make_topology_png.sh topology_testbed 1480 1040` 처럼 그림마다.

## 측정 데이터 (data/)

`testbed_scenarios.json`(테스트베드 17단계) · `evidence/`(시나리오 S1~S6 증거 json · pcap · 타임라인) · `measure_rounds.json` · `testbed_sidecar.json` · `testbed_plant.json` · `testbed_plc.json`(OpenPLC 공격·방어 7단계) · `attack_suite.json`(공격 묶음 51개, `tools/attack_suite.py --save`) · `defense_metrics.json` · `k8s_microservices_netpol.json` · `k8s_netpol.json` · `hai21_eval_*.json`(공개 ICS 데이터셋) · `level_baseline.*` · `kisa_*`(KISA 점검표 대조) · `kernel/`. 시험 로그는 `test_logs/`, 터미널 시연 녹화는 `demo/`.
