@echo off
chcp 65001 >nul
rem 통합 관제 앱 데모 - 개인 계정(비밀번호 + 인증 앱) · 섀도 모드를 켜고 시작 (1.1.1). Docker Desktop 필요.
rem 처음 한 번: 이 PC 에서 계정 kim(운전원) · lee(조회 전용)를 새로 만들어 accounts.env 에 쓰고 비밀번호를 보여 준다.
rem 그다음부터: 같은 계정으로 시작. 계정을 새로 만들려면 accounts.env 를 지우고 다시 실행.
cd /d "%~dp0"
docker compose build api
if errorlevel 1 goto fail
if not exist accounts.env (
  docker run --rm -v "%cd%:/out" rtu-api:demo python -m app.accounts demo-env /out/accounts.env
  if errorlevel 1 goto fail
) else (
  echo.
  echo  이미 만든 계정으로 시작합니다. 비밀번호는 accounts-login.txt 에 있습니다.
)
docker compose --env-file accounts.env up -d --build
if errorlevel 1 goto fail
echo.
echo  관제 앱: http://127.0.0.1:8090/console/
echo  1. 계정 kim + 비밀번호만 넣고 6자리 칸은 비운 채 로그인 → 인증 앱 등록 QR 이 뜬다
echo  2. 휴대폰 Google Authenticator 로 QR 을 찍고, 나온 6자리를 넣어 다시 로그인
echo  3. 섀도 모드: 탐지 · 사건은 생기고 차단 · 안전 모드는 실행하지 않는다 (대응 기록에 SHADOW)
echo  토큰 로그인(demo-operator)도 그대로 된다. 끄기: stop.cmd
start "" http://127.0.0.1:8090/console/
pause
exit /b 0

:fail
echo.
echo [실패] Docker Desktop 이 켜져 있는지 확인하세요. 테스트베드(testbed)를 같이 띄웠다면 먼저 끄세요 - 같은 주소를 씁니다.
pause
exit /b 1
