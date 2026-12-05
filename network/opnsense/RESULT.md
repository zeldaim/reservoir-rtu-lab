# OPNsense 실측 결과 (2026-12-05)

Hyper-V 사설 스위치 3개(IT 10.20.0.0/24 · OT 10.10.0.0/24 · DMZ 10.30.0.0/24)를 OPNsense 26.7 VM 이 라우팅하고,
probe VM(Alpine, netns)이 구역마다 호스트 IP 를 달고 TCP 연결을 시도했다. 기대값은 `network/policy.json` 에서 만든다.
`python network/opnsense/lab.py setup | measure | apply | clear`

## 양성 대조 (규칙 넣기 전)
LAN(IT) 에서 시작하는 연결만 열리고(OPNsense 기본 "Default allow LAN"), OT·DMZ 에서 시작하는 연결은 모두 닫힘 → 측정 경로 정상.
이때 IT→OT 3건(deny5~7)이 열려 있었다 = 규칙 없는 기본값의 위험.

## 규칙 적용 후: 10/10 일치
허용 통로 4개(C1 rtu→tunnel:443, C3 nginx→api:8000, C4 operator_pc→nginx:80, C6 modbus_gw→nginx:80) 열림,
must_deny 6건(tunnel→api, api→rtu, api→modbus_gw, operator_pc→modbus_gw, rtu→api, scada→api) 닫힘.

## 알아 둘 점
- LAN 의 레거시 "Default allow LAN to any" 는 API 로 끌 수 없다(순번 1, toggle_rule 400). GUI 에서 한 번 꺼야 한다.
  끄기 전에는 통로 허용 규칙 뒤의 전체 차단 규칙(순번 900000)이 효과가 없었다.
- 시험용 호스트 IP 는 구역당 여러 개(api .10, operator_pc .11 ...)를 probe 한 대에 단 것이다. 실제 장비 분리 검증은 아님.
- probe 의 netns · IP 는 재부팅하면 사라진다 → `lab.py setup`.

## 적용된 규칙 화면
![OPNsense 방화벽 규칙](../../docs/img/opnsense_firewall_rules.png)
LAN 기본 허용 2줄은 꺼져 있고(회색), 통로 허용 4개(OPT1 2 · OPT2 1 · LAN 1) 뒤에 LAN 전체 차단이 있다.
