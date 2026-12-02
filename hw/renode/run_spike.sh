#!/bin/sh
# 스파이크 3단계: Renode 의 STM32(FDCAN) -> vcan0 -> 우리 파이썬 CAN-IDS (레포 밖 실습 파일)
modprobe vcan
ip link del vcan0 2>/dev/null; ip link add dev vcan0 type vcan
ip link set vcan0 mtu 72; ip link set up vcan0
cd /mnt/d/reservoir-rtu-lab || exit 1
/opt/canenv/bin/python -m fieldbus.socketcan_demo --seconds 26 > /tmp/ids_out.txt 2>&1 &
sleep 2
cd /opt/renode/portable || exit 1
timeout 100 ./renode --disable-xwt --console /mnt/d/reservoir-rtu-lab/hw/renode/spike.resc > /tmp/spike_renode2.txt 2>&1
wait
echo "=== 우리 IDS 출력 (Renode 의 STM32 프레임이 섞인 버스) ==="; cat /tmp/ids_out.txt
