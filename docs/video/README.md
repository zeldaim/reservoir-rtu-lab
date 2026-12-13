# 시연 영상 결과물 (2026-12-08)

영상은 대시보드 · Wokwi 화면, 명령어는 캡처 이미지. 대본: `../시연영상_대본.md` · 설명: `../시연영상_2차_설명.md` · 문제와 조치: `../archive/트러블슈팅_2026-12-08.md` (C · E 절).
모두 이 PC 안의 시뮬레이션 · 합성 사건이다 - 실제 시설 아님. 캡처에 토큰 값은 없다 (`$OP_TOKEN` 으로만 표시).

> **영상 파일은 저장소에 없다 (2026-12-13 부터).** 아래 `clips/*.mp4` 는 GitHub Release `media-2026-12-13` 에서 받는다 - 파일별 링크: [../MEDIA.md](../MEDIA.md).

| 파일 | 클립 · 장면 | 만든 방법 |
|---|---|---|
| **`clips/RTU_시연_최종.mp4` (11:10)** | **최종 합본 (2026-12-10)** - 대본 순서: 1 회로 → B → C·D → 6 Modbus → 7 사이드카 → 7b → 7c J → 8 서버 탐지 → 9 ML → 9b AI 보고서 → 10 정리 | `edit/build_final.py` (1920x1080 으로 맞춰 이어 붙임, 화면 녹화라 무음) |
| **`clips/RTU_시연_제출판.mp4` (9:58)** | **제출판 (2026-12-11, 12-13 장면 7d 추가)** - 최종 합본과 같은 장면 순서 + 7d 필드버스 실시간 관제 화면(34초), 과제 요건(5~10분)에 맞춤. 줄인 곳: 정지 화면 · 제목 카드 길이, 장면 5 의 'D 분리 전' 구간 · 장면 7c 의 'SLOW_BRUTEFORCE 탐지' 구간 · 장면 9b AI 보고서 전체를 2배속. 내용 삭제 없음 | `edit/build_editions.py submit` (저장소 안 클립만 사용 - 다른 PC 의 원본 녹화 불필요) |
| **`clips/RTU_시연_전체판.mp4` (12:41)** | **전체판 (2026-12-13 생성)** - 제출판 장면을 배속 없이 + 전체판에만 7e 필드버스 Grafana(19초) · 7f 공격자 터미널 + 관제 화면 한 화면(34초, 같은 리눅스 vcan0). 선택 장면 A 계량 불일치 · B MicroPython 전송 · C 정수장 보안 관제는 자료 파일이 없어 빠졌다 - 생기면 `edit/build_editions.py full` 로 다시 만든다(없는 장면은 건너뛰고 알려 준다) | 필요한 파일: `clips/A_계량불일치.mp4` 또는 `captures/cmd_A.png`, `clips/B_micropython_전송.mp4`, `clips/C_정수장_보안관제.mp4` |
| `clips/B_정상운전_잠금_침입.mp4` (1:31) | 2 정상 운전 · 3 잠금 · 4 침입 · 급변 · 센서 래치 해제 (Wokwi MicroPython) | 사용자 녹화 2개 + `edit/build_b2.py` |
| `clips/CD_작업분리_전후.mp4` (2:11) | 5 작업 분리 후 process 210~272ms / 전 2,095~2,142ms | 사용자 녹화 + `edit/build_cd.py` |
| `clips/J_장치_서버_관제.mp4` (2:07) | 7c Wokwi C++ → 서명 사건 → 서버 탐지(SLOW_BRUTEFORCE) · 대응(NOTIFY) → Grafana, 수위 30초 보고(LEVEL_TEL) | 사용자 녹화 2개 + `edit/build_j.py` |
| `clips/7b_2차고도화_제출본.mp4` (2:13) | 7b S1 센서 위조 · S4 명령 주입 · S6 통신 단절 | 사용자 화면 녹화 + ffmpeg 편집 |
| `clips/7e_필드버스_Grafana.mp4` (19초, 전체판만) | 7e · 같은 필드버스 공격(버스오프 · 사칭 · 털린 센서 · 명령 위조)을 Grafana "필드버스 실시간" 대시보드로: 수위 실제 vs 보고 · 물질수지 잔차 · 경보 종류별 · 센서 TEC (2026-12-13) | `D:\practice\영상녹화\demo_grafana_fb.py` - 관제 화면 서버(`--metrics-port 9106 --speed 3`)에 공격을 넣고 약 100초 뒤 대시보드를 Edge 헤드리스로 녹화(기본 인증 헤더는 환경변수로). 시뮬레이션 지표 |
| `clips/7f_필드버스_vcan_합친화면.mp4` (36초, 전체판은 1~35.4초) | 7f · 한 화면: 왼쪽 관제 화면(`fieldbus/live`, 리눅스 vcan0 위) + 오른쪽 공격자 터미널. `candump` 로 ECU 프레임을 보고 `cansend` · `cangen` 으로 모르는 ID · 수위 위조(2.50 m) · 플러딩 → 왼쪽에 위조 프레임 · 보고 수위 · 펌프 정지 · 경보, ECU 별 키를 켜면 같은 위조가 MAC 거부. **같은 버스에서 동시에 녹화** (따로 찍은 화면을 붙이지 않음). 버스오프는 vcan 에 물리 계층이 없어 못 함 (2026-12-13) | WSL: `~/esv/bin/python fieldbus/live/server.py --socketcan vcan0 --mode none` → `D:\practice\영상녹화\demo_vcan_combo.py`(`/combo.html` 녹화 + WSL `vcan_combo.sh` 가 명령 실행 · 출력 줄을 POST /term 으로). 이전 터미널만 있던 판은 지웠다 |
| `clips/7d_필드버스_공격확장.mp4` (36초, 제출판은 1~35초) | 7d · 필드버스 실시간 관제 화면(`fieldbus/live`): 버스오프 · 사칭 · 털린 센서 · 명령 위조, 자막 포함 (2026-12-13) | 관제 화면(`python fieldbus/live/server.py --speed 2`)을 `D:\practice\영상녹화\demo_live_fb.py` 가 버튼 · 자막을 보내며 Edge 헤드리스로 녹화. 가상 CAN 시뮬레이션 |
| `clips/F_사이드카.mp4` (38초) | F · 장면 7 사이드카 (SCADA 8095) | Edge 헤드리스 화면 전송 녹화 + `run_sidecar.py` 6/6 |
| `clips/I_AI보고서.mp4` (32초) | I · 장면 9b 로컬 LLM 일일 보고서 → 12-02 검증 거부 줄 | 같은 녹화기 |
| `captures/cmd_S1 · S4 · S6.png` | 7b 명령 + 결과 | `demo_2cha.py` |
| `captures/cmd_F.png` | 장면 7 명령 + 결과 (대응 7건) | `demo_F.py` |
| `captures/cmd_E6.png` · `cmd_E8.png` | 장면 6 Modbus 무인증 쓰기 · 장면 8 느린 무차별 대입 + 보고서 | `demo_E.py` (임시 서버 8091) |
| `stills/A · H1 · H2 · G1 · G2` | 1 회로 · 9 ML 표(문서 3.28 · 3.29) · 10 정리 | `stills.py` |

촬영 완료 (2026-12-10). 사용자 원본 화면 녹화(수백 MB ~ 1.6GB)는 저장소에 넣지 않았다 - 이 PC `C:\Users\zeldaim\Videos\화면 녹화\`. 편집 스크립트의 원본 경로도 이 PC 기준이다.
진행 스크립트는 레포 밖 `D:\practice\영상녹화\` (`cdp_rec.py` 녹화기 · `demo_*.py` · `stills.py`).

## 7b 편집 다시 만들기
`edit/build.py` (ffmpeg concat: 제목 4초 + 원본 0-31 · 31-51 · 51-105초 + 하단 자막 `l*.txt` + 명령 캡처 `cmd_S*.png` 8초씩 + 자막 `c*.txt`).
글꼴 `font.ttf` 는 맑은 고딕 굵게 복사본이라 저장소에 넣지 않았다 - `C:\Windows\Fonts\malgunbd.ttf` 를 같은 폴더에 `font.ttf` 로 복사해서 쓴다.
원본 녹화(3:08, 2558x1460, 371MB)는 저장소 한도를 넘어 넣지 않았다 - 이 PC `C:\Users\zeldaim\Videos\RTU_7b_원본녹화_20261208-1145.mp4`.
