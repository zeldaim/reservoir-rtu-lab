### 하드닝 + RTU 룰 후 (최종 설정, Falco 뒤에 재생성)

| 행동 | 성공 | Falco 경보 |
|---|---|---|
| A1 셸 실행 (TTY) | **성공** | Terminal shell in container |
| A2 환경변수에서 장치 비밀 읽기 (/proc/1/environ) | **성공** | RTU read process environment, RTU shell spawned without terminal |
| A3 민감 파일 읽기 (/etc/shadow) | 실패 | RTU shell spawned without terminal |
| A4 서버 코드 변조 (/app/app/main.py 에 덧붙이기) | 실패 | RTU shell spawned without terminal |
| A5 /etc 아래 쓰기 | 실패 | RTU shell spawned without terminal |
| A6 새 실행 파일 떨구고 실행 (/tmp) | 실패 | RTU shell spawned without terminal |
| A7 도구 설치 (pip install --user six) | 실패 | RTU package install attempt |
| A8 외부 연결 (1.1.1.1:443 TCP) | 실패 | - |
| A9 권한 상승 시도 (setuid 바이너리 su) | 실패 | RTU shell spawned without terminal |
| A10 DB 파일 직접 읽기 (/data/rtu.db) | **성공** | RTU database read by unexpected process, RTU shell spawned without terminal |

성공 3/10 · Falco 가 본 행동 9/10
