# 데모를 인터넷 임시 주소(Cloudflare quick tunnel)로 잠깐 연다 - 시연 · 원격 확인용.
#   powershell -ExecutionPolicy Bypass -File tunnel.ps1          열기
#   powershell -ExecutionPolicy Bypass -File tunnel.ps1 -Stop    닫기 (데모 토큰 · 비밀도 기본값으로 되돌린다)
#
# 열 때마다 로그인 토큰 · 테스트베드 내부 토큰 · 장치 비밀을 전부 무작위로 바꾼다.
# 기본값(demo-operator · op-lab · sec-*)은 저장소에 공개된 값이라, 그대로 열면 누구나 로그인하거나 가짜 장치 사건을 넣을 수 있다.
# 한계: 대시보드 플러그인(Grafana · SCADA 화면 …)은 127.0.0.1 주소라 원격에서는 안 뜬다 (앱이 안내 문구를 보여 준다).
#       관제 · 점검 · 보고서 메뉴는 원격에서도 된다. 다 보면 반드시 -Stop.
param([switch]$Stop)
$ErrorActionPreference = "Continue"   # PowerShell 5.1 은 docker 의 stderr 출력을 오류로 바꿔서, Stop 이면 중간에 멈춘다
Set-Location $PSScriptRoot

if ($Stop) {
    docker compose --profile tunnel stop tunnel
    docker compose up -d                       # 환경 변수 없이 다시 = 기본 데모 값
    Write-Host "터널 닫음. 로그인 토큰은 다시 demo-operator."
    exit 0
}

$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()   # 암호학적 난수 (Get-Random 은 예측 가능)
function New-Token { $b = New-Object byte[] 24; $rng.GetBytes($b); ($b | ForEach-Object { $_.ToString("x2") }) -join "" }

$env:DEMO_TOKEN = New-Token
$env:LAB_TOKEN = New-Token
$env:RTU_SECRET = New-Token
$env:IDS_SECRET = New-Token
$env:PLANT_SECRET = New-Token
$env:PLANT_MON_SECRET = New-Token
$env:MQTT_BRIDGE_PASSWORD = New-Token
$env:MQTT_VIEWER_PASSWORD = New-Token

docker compose up -d                           # 새 토큰 · 비밀로 다시 만든다 (사건 기록은 남는다)
docker compose --profile tunnel up -d tunnel

$url = $null
for ($i = 0; $i -lt 30 -and -not $url; $i++) {
    Start-Sleep -Seconds 2
    $m = (docker compose logs tunnel 2>&1 | Select-String -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" | Select-Object -Last 1)
    if ($m) { $url = $m.Matches[0].Value }
}
if (-not $url) { Write-Host "터널 주소를 못 얻었습니다: docker compose logs tunnel"; exit 1 }

Write-Host ""
Write-Host "공개 주소 : $url/console/"
Write-Host "로그인 토큰: $env:DEMO_TOKEN   (이 창에서만 보인다 - 보여 줄 사람에게만 따로 전달)"
Write-Host "다 보면    : powershell -ExecutionPolicy Bypass -File tunnel.ps1 -Stop"
