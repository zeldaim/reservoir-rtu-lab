#!/bin/sh
# WSL Ubuntu 안에서 Renode 와 ARM 컴파일러 설치 시험 (레포 밖 실습 파일). 1단계 스파이크용.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq gcc-arm-none-eabi binutils-arm-none-eabi libnewlib-arm-none-eabi curl ca-certificates tar 2>&1 | tail -1
arm-none-eabi-gcc --version | head -1
mkdir -p /opt/renode && cd /opt/renode
URL=$(curl -fsSL https://api.github.com/repos/renode/renode/releases/latest | grep -o 'https://[^"]*linux-portable[^"]*\.tar\.gz' | head -1)
echo "renode asset: $URL"
[ -f renode.tar.gz ] || curl -fL -o renode.tar.gz "$URL"
ls -la renode.tar.gz
[ -d portable ] || (mkdir portable && tar xzf renode.tar.gz -C portable --strip-components=1)
ls portable | head -8
