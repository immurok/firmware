#!/bin/bash
# 检测固件 1.9.7 的 AUTH_REVOKE（撤销指纹授权）。macOS，设备需已连到本机。
#   ./run.sh           全部用例（要在设备旁按提示触摸）
#   ./run.sh --auto    只跑不用触摸的
#   ./run.sh 5 6       只跑指定用例
#   ./run.sh --help    用例列表
# 退出码：0 通过，1 有失败，2 没跑起来，3 有无效项
set -e
cd "$(dirname "$0")"
bin=.build/auth-revoke-check
if [ ! -x "$bin" ] || [ main.swift -nt "$bin" ]; then
    mkdir -p .build
    swiftc -O -swift-version 5 main.swift -o "$bin"
fi
exec "$bin" "$@"
