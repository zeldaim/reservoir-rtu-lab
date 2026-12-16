@echo off
chcp 65001 >nul
rem 통합 관제 앱 데모 시작 (Windows, Docker Desktop 필요). 처음 한 번은 이미지 빌드로 5~10분.
cd /d "%~dp0"
docker compose up -d --build
if errorlevel 1 (
  echo.
  echo [실패] Docker Desktop 이 켜져 있는지 확인하세요. 테스트베드^(testbed^)를 같이 띄웠다면 먼저 끄세요 - 같은 주소를 씁니다.
  exit /b 1
)
echo.
echo 관제 앱: http://127.0.0.1:8090/console/   (운전원 토큰: demo-operator)
echo Grafana: 앱 안 '대시보드' 메뉴에서 admin / change-me-lab-only 로 한 번 로그인
echo 끄기: stop.cmd
start "" http://127.0.0.1:8090/console/
