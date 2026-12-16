@echo off
chcp 65001 >nul
rem 데모 끄기. 데이터(사건 · 판정)까지 지우려면: stop.cmd all
cd /d "%~dp0"
if /i "%1"=="all" (
  docker compose --profile tunnel down -v
) else (
  docker compose --profile tunnel down
)
