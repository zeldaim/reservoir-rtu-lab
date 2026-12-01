### 하드닝 전

| 행동 | 성공 | Falco 경보 |
|---|---|---|
| A1 셸 실행 (TTY) | **성공** | Terminal shell in container |
| A2 환경변수에서 장치 비밀 읽기 (/proc/1/environ) | **성공** | - |
| A3 민감 파일 읽기 (/etc/shadow) | 실패 | - |
| A4 서버 코드 변조 (/app/app/main.py 에 덧붙이기) | 실패 | - |
| A5 /etc 아래 쓰기 | 실패 | - |
| A6 새 실행 파일 떨구고 실행 (/tmp) | **성공** | Drop and execute new binary in container |
| A7 패키지 관리자 실행 (pip) | **성공** | - |
| A8 외부 연결 (1.1.1.1:443 TCP) | **성공** | - |
| A9 권한 상승 시도 (setuid 바이너리 su) | 실패 | - |
| A10 DB 파일 직접 읽기 (/data/rtu.db) | **성공** | - |

성공 6/10 · Falco 가 본 행동 2/10
