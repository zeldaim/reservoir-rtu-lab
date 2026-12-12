#!/bin/bash
# OpenPLC 준비 · 시작.
#   --build-only  이미지 빌드 때 한 번: ST 프로그램 등록 · 컴파일, 원격 I/O(슬레이브 장치) 등록, 켜지면 바로 RUN
#   (인자 없음)   컨테이너 시작: 테스트베드 경로 설정 뒤 OpenPLC 웹서버(런타임 포함) 실행
set -e
W=/openplc/webserver
IOSIM_IP="${IOSIM_IP:-192.168.10.15}"
if [ "$1" = "--build-only" ]; then
  cp /plc/reservoir.st "$W/st_files/reservoir.st"
  sqlite3 "$W/openplc.db" <<SQL
INSERT INTO Programs (Name, Description, File, Date_upload) VALUES ('reservoir', 'reservoir level control (repo testbed/plc/reservoir.st)', 'reservoir.st', strftime('%s','now'));
UPDATE Settings SET Value='true' WHERE Key='Start_run_mode';
UPDATE Settings SET Value='100' WHERE Key='Slave_polling';
UPDATE Settings SET Value='disabled' WHERE Key IN ('Dnp3_port','Enip_port');
UPDATE Settings SET Value='false' WHERE Key='snap7';
INSERT INTO Slave_dev (dev_name, dev_type, slave_id, com_port, baud_rate, parity, data_bits, stop_bits, ip_address, ip_port,
  di_start, di_size, coil_start, coil_size, ir_start, ir_size, hr_read_start, hr_read_size, hr_write_start, hr_write_size, pause)
  VALUES ('iosim', 'TCP', 1, '', 0, 'None', 8, 1, '$IOSIM_IP', 502, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0);
SQL
  cd "$W"
  ./scripts/compile_program.sh reservoir.st
  /openplc/.venv/bin/python3 -c "import webserver; webserver.generate_mbconfig()"
  grep -q "$IOSIM_IP" "$W/mbconfig.cfg"
  exit 0
fi
# 테스트베드 경로 (다른 OT 장치와 같다): 인터넷으로 나가는 기본 경로를 지우고 IT · ATK 망은 라우터로
if [ -n "$OT_ROUTER" ]; then
  ip route del default || true
  ip route add 192.168.20.0/24 via "$OT_ROUTER"
  ip route add 192.168.30.0/24 via "$OT_ROUTER"
fi
exec /openplc/start_openplc.sh
