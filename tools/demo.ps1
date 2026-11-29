# 시연 영상용 자동 실행 (장면 7~9) - 녹화를 켜고 이 파일 하나만 실행하면 된다.
#   powershell -ExecutionPolicy Bypass -File tools\demo.ps1            (장면 사이 4초)
#   powershell -ExecutionPolicy Bypass -File tools\demo.ps1 -Pause 6   (천천히)
#   powershell -ExecutionPolicy Bypass -File tools\demo.ps1 -Pause 0   (확인용 - 빠르게)
# 준비: python server\tools\provision.py 를 한 번 실행해 둔 상태 (server\.env, firmware\rtu\secrets.h)
# 하는 일: 서버 + Modbus 게이트웨이를 숨김 창으로 띄우고, 가짜 장치 사건 -> 탐지 -> 자동 대응 -> 재공격 거부 -> 해제를 보여 준 뒤 모두 끈다.
# 화면에는 토큰 같은 비밀값을 출력하지 않는다. 장면 7~9의 사건은 합성이다 (펌웨어가 METER 를 아직 보내지 않음).
param([int]$Pause = 4)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = 'utf-8'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Say($t)  { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan; Start-Sleep -Seconds $Pause }
function Note($t) { Write-Host "  > $t" -ForegroundColor Yellow }
function Hold($s) { if ($s -gt 0) { Start-Sleep -Seconds $s } }

$envFile = Join-Path $Root 'server\.env'
if (-not (Test-Path $envFile)) { throw 'server\.env 가 없다. 먼저 python server\tools\provision.py 를 실행하세요.' }
foreach ($line in Get-Content $envFile -Encoding UTF8) {
    if ($line -match '^(DEVICES|OPERATORS)=(.*)$') { Set-Item -Path ('env:' + $Matches[1]) -Value $Matches[2] }
}
$op = (ConvertFrom-Json $env:OPERATORS)[0]
$env:OPERATOR_TOKEN = $op.token
$Site = $op.sites[0]
$Api = "http://127.0.0.1:8090/api/v1/sites/$Site"
$Hdr = @{ Authorization = "Bearer $($op.token)" }
$env:RECON_ENABLED = '1'                                    # 차단한 출발지를 정찰 (허용 범위 = 이 PC 루프백뿐 - 범위 밖은 스캔하지 않음)
$env:DB_PATH = Join-Path $env:TEMP ('rtu-demo-' + [guid]::NewGuid().ToString('N') + '.db')

foreach ($port in 8090, 5020) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "포트 $port 를 이미 쓰고 있다. 먼저 끄고 다시 실행하세요." }
}

function Get-Json($uri, $method = 'Get') {
    $r = Invoke-WebRequest -UseBasicParsing -Method $method -Uri $uri -Headers $Hdr
    [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json
}
$script:seenDet = 0
$script:seenResp = 0
function Show-NewDetections {
    $all = @((Get-Json "$Api/detections").detections)
    $new = @($all | Select-Object -Skip $script:seenDet)
    $script:seenDet = $all.Count
    if ($new.Count -eq 0) { Write-Host '  탐지 없음 (정상)' -ForegroundColor Green }
    foreach ($d in $new) { Write-Host ('  탐지 [{0}] {1}' -f $d.kind, $d.detail) -ForegroundColor Red }
}
function Show-NewResponses {
    $all = @((Get-Json "$Api/responses").responses)
    $new = @($all | Select-Object -Skip $script:seenResp)
    $script:seenResp = $all.Count
    $shown = @{}
    foreach ($r in $new) {                                  # 30분 · 24시간 두 창이 같은 대응을 두 번 만들면 한 번만 보여 준다
        $key = $r.action + '|' + $r.detail
        if ($shown.ContainsKey($key)) { continue }
        $shown[$key] = $true
        Write-Host ('  대응 [{0}] {1}' -f $r.action, $r.detail) -ForegroundColor Magenta
    }
}
function Show-Report {
    $r = Get-Json "$Api/report" "Post"
    Write-Host ('  보고서: 위험 {0} / {1} / LCD [{2}]' -f $r.report.risk_level, $r.report.title, $r.report.lcd_line) -ForegroundColor White
}
function Send-Fake($scenario) { & python server\tools\fake_device.py --url http://127.0.0.1:8090 --scenario $scenario | Out-Null }

$srv = $null; $gw = $null
try {
    $srv = Start-Process python -ArgumentList '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', '8090' `
        -WorkingDirectory (Join-Path $Root 'server') -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 30; $i++) {
        try { Invoke-RestMethod 'http://127.0.0.1:8090/healthz' | Out-Null; break } catch { Start-Sleep -Seconds 1 }
        if ($i -eq 29) { throw '서버가 뜨지 않았다' }
    }
    $gw = Start-Process python -ArgumentList 'modbus\gateway.py', '--server', 'http://127.0.0.1:8090', '--port', '5020' `
        -WorkingDirectory $Root -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 3

    Clear-Host
    Write-Host '무인 배수지 RTU 보안 관제 - 서버 탐지와 자동 대응 시연' -ForegroundColor Green
    Write-Host '(이 PC 안에서만 동작 - 합성 사건, 실제 시설 아님)'

    # ── 장면 7: 발전 · 양수 계량 일관성 ──
    Say '장면 7. 발전 계량이 수위와 밸브 상태와 맞는가'
    Note '정상: 밸브 열림 수위 172cm, 계량 13.4kW (계산값 13.4kW)'
    Send-Fake 'power_normal'
    Show-NewDetections
    Hold $Pause
    Note '계량 위조: 밸브는 열렸는데 계량기는 발전 0.0kW 라고 보고'
    Send-Fake 'power_fdi'
    Show-NewDetections
    Show-NewResponses
    Show-Report
    Hold $Pause
    Note '운전원이 안전 모드를 해제하고 정상 계량으로 되돌린다'
    Invoke-RestMethod -Method Delete "$Api/safe_mode" -Headers $Hdr | Out-Null
    Send-Fake 'power_normal'
    $script:seenResp = @((Get-Json "$Api/responses").responses).Count
    Start-Sleep -Seconds 3

    # ── 장면 8: Modbus TCP ──
    Say '장면 8. Modbus TCP - 인증 없는 쓰기와 자동 차단'
    Note '1) 정상 SCADA: 읽기만 한다'
    & python modbus\scada_demo.py read
    Hold $Pause
    Note '2) 공격자: 로그인 없이 펌프 코일을 쓴다 (FC05) - 쓰기는 기본 거부라 첫 시도부터 거부된다 (3.21). 서버는 시도를 탐지해 차단 · 안전 모드까지 건다'
    & python modbus\scada_demo.py attack
    Start-Sleep -Seconds 2
    Show-NewDetections
    Show-NewResponses
    Hold $Pause
    Note '3) 게이트웨이가 차단 목록을 받은 뒤 같은 공격을 다시 한다 - 이번엔 차단 · 안전 모드로도 거부된다 (이중 방어)'
    Start-Sleep -Seconds 2
    & python modbus\scada_demo.py attack
    Hold $Pause
    Note '4) 읽기는 차단 중에도 계속 된다'
    & python modbus\scada_demo.py read
    Hold $Pause
    Note '5) 운전원이 차단을 해제한다 (오탐으로 갇히지 않게)'
    Invoke-RestMethod -Method Delete "$Api/blocklist/127.0.0.1" -Headers $Hdr | Out-Null
    Invoke-RestMethod -Method Delete "$Api/safe_mode" -Headers $Hdr | Out-Null
    Write-Host '  차단 · 안전 모드 해제됨' -ForegroundColor Green
    Show-NewResponses
    Hold $Pause
    Note '6) 쓰기 없이 읽기만으로 하는 정찰: 존재하지 않는 주소를 훑는다 (쓰기 규칙은 못 보는 유형)'
    & python modbus\scada_demo.py scan
    Start-Sleep -Seconds 3
    Show-NewDetections
    Show-NewResponses
    Hold $Pause
    Note '7) 허니팟: 공격자가 실제로 하는 순서(스캔 -> 공격)를 재현한다. 스캔에 허니팟 포트가 걸리면 쓰기 전에 이미 차단된다'
    & python modbus\scada_demo.py killchain --wait 3
    Start-Sleep -Seconds 1
    Show-NewDetections
    Show-NewResponses
    Invoke-RestMethod -Method Delete "$Api/blocklist/127.0.0.1" -Headers $Hdr | Out-Null
    Invoke-RestMethod -Method Delete "$Api/safe_mode" -Headers $Hdr | Out-Null
    Write-Host '  차단 · 안전 모드 해제됨' -ForegroundColor Green

    # ── 장면 9: 서버 탐지 · 사고 보고서 ──
    Say '장면 9. 장치 잠금 기준 아래로 천천히 하는 PIN 무차별 대입'
    Note '16초마다 1번씩 40번 틀린 PIN: 60초 안에 4번이라 장치는 한 번도 잠기지 않는다'
    Send-Fake 'slow'
    Show-NewDetections
    Show-NewResponses
    Show-Report
    Hold $Pause

    Say '끝'
    Write-Host '  한계: 출발지 IP 기준 거부라 같은 망의 IP 위조에는 약하고, 탐지는 규칙 기반이며, 장치는 HTTPS 이고 Modbus 는 서버와 SCADA 사이에서만 쓴다.'
}
finally {
    foreach ($p in $gw, $srv) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    if (Test-Path $env:DB_PATH) { Remove-Item $env:DB_PATH -Force -ErrorAction SilentlyContinue }
}
