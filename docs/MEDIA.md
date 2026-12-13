# 영상 · 발표 자료 · PDF 받기

큰 바이너리(영상 · PPT · PDF)는 저장소 이력을 무겁게 해서 2026-12-13 부터 git 에 넣지 않고 GitHub Release **`media-2026-12-13`** 에 둔다. 다시 만드는 스크립트(`docs/video/edit/` · `docs/ppt/build_ppt.js`)는 저장소에 그대로 있고, 만든 결과물은 `.gitignore` 로 빠진다.

| 원래 경로 | 받기 | 내용 |
|---|---|---|
| `docs/video/clips/RTU_시연_제출판.mp4` | [rtu-demo-submission-9m58.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-demo-submission-9m58.mp4) | 시연 영상 제출판 (9:58) |
| `docs/video/clips/RTU_시연_전체판.mp4` | [rtu-demo-full-12m41.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-demo-full-12m41.mp4) | 시연 영상 전체판 (12:41) |
| `docs/video/clips/RTU_시연_최종.mp4` | [rtu-demo-final-11m10.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-demo-final-11m10.mp4) | 시연 영상 최종 합본 (11:10, 12-10) |
| `docs/video/clips/B_정상운전_잠금_침입.mp4` | [scene-B-normal-lock-intrusion.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-B-normal-lock-intrusion.mp4) | 장면 2~4 |
| `docs/video/clips/CD_작업분리_전후.mp4` | [scene-CD-task-split.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-CD-task-split.mp4) | 장면 5 |
| `docs/video/clips/J_장치_서버_관제.mp4` | [scene-J-device-server.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-J-device-server.mp4) | 장면 7c |
| `docs/video/clips/7b_2차고도화_제출본.mp4` | [scene-7b-hardening.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-7b-hardening.mp4) | 장면 7b |
| `docs/video/clips/7d_필드버스_공격확장.mp4` | [scene-7d-fieldbus-live.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-7d-fieldbus-live.mp4) | 장면 7d |
| `docs/video/clips/7e_필드버스_Grafana.mp4` | [scene-7e-fieldbus-grafana.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-7e-fieldbus-grafana.mp4) | 장면 7e |
| `docs/video/clips/7f_필드버스_vcan_합친화면.mp4` | [scene-7f-fieldbus-vcan.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-7f-fieldbus-vcan.mp4) | 장면 7f |
| `docs/video/clips/F_사이드카.mp4` | [scene-F-sidecar.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-F-sidecar.mp4) | 장면 7 |
| `docs/video/clips/I_AI보고서.mp4` | [scene-I-ai-report.mp4](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/scene-I-ai-report.mp4) | 장면 9b |
| `docs/ppt/rtu-portfolio.pptx` | [rtu-portfolio.pptx](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-portfolio.pptx) | 발표 자료 PPT (43장) |
| `docs/ppt/rtu-portfolio.pdf` | [rtu-portfolio.pdf](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/rtu-portfolio.pdf) | 발표 자료 PDF (LibreOffice 변환) |
| `docs/개발문서_필드버스.pdf` | [fieldbus-devdoc.pdf](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/fieldbus-devdoc.pdf) | 필드버스 개발문서 PDF |

원래 경로에 두고 쓰려면 받은 파일을 그 경로 · 이름으로 저장한다 (예: `rtu-demo-submission-9m58.mp4` → `docs/video/clips/RTU_시연_제출판.mp4`). `docs/video/edit/build_editions.py` 는 원래 경로의 장면 클립을 읽는다.
