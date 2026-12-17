# 최종 제출물 (2026-12-18 확정판)

과목: 임베디드프로그래밍(아두이노) · 작성자: 이현정 (학번 21933311)

| 파일 | 내용 |
|---|---|
| [구현설명서.pdf](구현설명서.pdf) · [구현설명서.md](구현설명서.md) | 구현 설명서 - 1 인프라 · 2 네트워크 · 3 보안 · 4 동작 확인/보안 체크 · 5 결과 · 6 결론 · 7 트러블슈팅, 장마다 구성도 · 용어, 부록 A 용어 · B 시연 장면 · C 소스 구성 · E 결과보고서 대응표 · F 아키텍처 문서(구조와 신뢰 경계) · G 부가 제출물(통합 관제 앱) |
| [개발문서.pdf](개발문서.pdf) · [개발문서.md](개발문서.md) | 개발 문서 - 기획 의도 · 주요 기능 · 구현 과정(펌웨어 코드 해설 · 측정 · 한계) · 개선 방향, 장마다 용어 상자, 구성도 그림 2~5(최종 토폴로지 · 전송 경로 · 테스트베드 · 쿠버네티스), 부록 F 용어 |
| [결과보고서.pptx](결과보고서.pptx) · [결과보고서.pdf](결과보고서.pdf) | 결과보고서 47장 (13장은 12-18 추가: 시리얼 사건 로그 Wokwi 실제 출력 · 46 · 47장은 12-17 추가: 통합 관제 앱 · 실제 정수장 수질 위의 공격 탐지). 각 장 왼쪽 아래 = 시연 파일 장면 · 시각, 오른쪽 아래 = 구현 설명서 절 번호 |
| 소스코드 (저장소에 없음) | 제출한 소스코드 모음 = 장치 펌웨어(`firmware/rtu_py` · `rtu` · `doorlock`) 사본 + 코드 설명서 + `run_tests.py`. 사본이라 저장소에 두지 않고 `python tools/collect_submission_code.py 제출/소스코드` 로 만든다. 제출한 그대로의 zip 은 릴리스 submission-2026-12-18 의 `rtu-source-code.zip` |
| [펌웨어_코드설명서.pdf](펌웨어_코드설명서.pdf) · [.md](펌웨어_코드설명서.md) | 펌웨어 코드 설명서 (6쪽) - 소스코드 모음 맨 위에 같은 PDF 가 들어 있다 |
| [시연파일.mp4](시연파일.mp4) | 시연 파일(영상, 전체판 12분 13초 (끝의 "정리" 장면은 잘랐다)). 화면에 보이던 저장소 폴더 경로 한 줄(4:46~4:58)은 가렸다 |
| [부가_통합관제앱/](부가_통합관제앱/실행안내.md) | **부가 제출물 (12-16 · 12-17 갱신)** - 통합 관제 앱 실행 안내([PDF](부가_통합관제앱/실행안내.pdf)) · 실행 패키지(통합관제앱_패키지.zip 1.1.1, 압축을 풀고 `demo\start.cmd`, 개인 계정 · 인증 앱 등록 QR · 섀도 모드까지 보려면 `demo\start_accounts.cmd`) · 시연 영상([통합관제앱_시연.mp4](부가_통합관제앱/통합관제앱_시연.mp4), 1분 45초) · 화면 12개. 정수장 수질의 평소 값은 실제 정수장 기록(한국수자원공사 공공데이터)을 재생한다. 시연 파일(본 영상)에는 없다 (구현 설명서 부록 G · 결과보고서 42 · 43장) |

## 부가 제출물 화면 (2026-12-17, 왼쪽 메뉴 순서)

| | | |
|---|---|---|
| **관제 · 개요**<br><img src="부가_통합관제앱/img/console_app_overview.png" width="280"> | **관제 · 사건**<br><img src="부가_통합관제앱/img/console_app_cases.png" width="280"> | **관제 · 규칙별 오탐률**<br><img src="부가_통합관제앱/img/console_app_rules.png" width="280"> |
| **점검 항목**<br><img src="부가_통합관제앱/img/console_app_checks.png" width="280"> | **보고서**<br><img src="부가_통합관제앱/img/console_app_report.png" width="280"> | **Grafana 정수장 보안 관제**<br><img src="부가_통합관제앱/img/console_app_grafana_plant.png" width="280"> |
| **Grafana 배수지 RTU 상태**<br><img src="부가_통합관제앱/img/console_app_grafana_reservoir.png" width="280"> | **Grafana 필드버스 실시간 (공격 중)**<br><img src="부가_통합관제앱/img/console_app_grafana_fieldbus.png" width="280"> | **Prometheus 경보**<br><img src="부가_통합관제앱/img/console_app_prom_alerts.png" width="280"> |
| **SCADA HMI (배수지)**<br><img src="부가_통합관제앱/img/console_app_scada.png" width="280"> | **정수장 공정 HMI (실제 수질)**<br><img src="부가_통합관제앱/img/console_app_plant_hmi.png" width="280"> | **필드버스 HMI (공격 중)**<br><img src="부가_통합관제앱/img/console_app_fieldbus_hmi.png" width="280"> |

## 만드는 법

- 결과보고서.pptx 는 직접 편집한 판이 원본이다 (`docs/ppt/build_ppt.js` 로 다시 만들면 편집 내용이 사라진다).
- 개발문서.pdf 는 `python tools/md_to_pdf.py 제출/개발문서.md 제출/개발문서.pdf` 로 만든다.
- 제출 문서는 PDF · PPT 만이다. 12-15 판 워드(.docx)는 릴리스 submission-2026-12-15 에 있다.
- 구현설명서 부록 F 그림은 `docs/img/` 에 있다 (`../docs/img/...` 로 불러온다).
- 제출 zip 전체는 릴리스 submission-2026-12-18 의 `rtu-final-submission.zip`.
- 결과보고서.pdf 는 LibreOffice 로 만든다: `soffice --headless --convert-to pdf 결과보고서.pptx` (WSL Ubuntu, 맑은 고딕 설치됨).
- 구현설명서.pdf 는 `python tools/md_to_pdf.py 제출/구현설명서.md 제출/구현설명서.pdf` 로 만든다.
- 소스코드는 `python tools/collect_submission_code.py 제출/소스코드` 로 모은다 (원본은 저장소의 각 폴더).
- 부가 제출물 패키지는 `python tools/build_demo_package.py 제출/부가_통합관제앱/통합관제앱_패키지.zip` 로 만든다 (커밋된 상태에서, 저장소 주소 가림). 실행안내.pdf 는 `python tools/md_to_pdf.py 제출/부가_통합관제앱/실행안내.md 제출/부가_통합관제앱/실행안내.pdf`.
