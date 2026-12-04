#!/bin/bash
#
# hostsim（ESP32-S3）编译 + 烧录
#
#   ./flash.sh                 # 编译 + 烧录
#   ./flash.sh -b              # 只编译
#   ./flash.sh -m              # 编译 + 烧录 + 串口监视器（Ctrl+] 退出）
#   ./flash.sh -p /dev/ttyACM0 # 指定串口
#   ./flash.sh --erase         # 烧录前整片擦除（连同 NVS 里的 bond）
#   ./flash.sh -- <idf.py 参数> # 透传，如 ./flash.sh -- menuconfig
#
# ESP-IDF：优先 $IDF_PATH，否则 ~/esp/esp-idf。已在 v6.1.1 上核对。
#
set -e
cd "$(dirname "$0")"

BUILD_ONLY=0; MONITOR=0; ERASE=0; PORT=""; PASS=()
while [ $# -gt 0 ]; do
    case "$1" in
        -b) BUILD_ONLY=1 ;;
        -m) MONITOR=1 ;;
        -p) PORT="$2"; shift ;;
        --erase) ERASE=1 ;;
        --) shift; PASS=("$@"); break ;;
        *) echo "未知参数: $1" >&2; exit 2 ;;
    esac
    shift
done

if ! command -v idf.py >/dev/null 2>&1; then
    : "${IDF_PATH:=$HOME/esp/esp-idf}"
    if [ ! -f "$IDF_PATH/export.sh" ]; then
        echo "找不到 ESP-IDF（$IDF_PATH）。装法：" >&2
        echo "  git clone -b v6.1.1 --recursive https://github.com/espressif/esp-idf.git ~/esp/esp-idf" >&2
        echo "  ~/esp/esp-idf/install.sh esp32s3" >&2
        exit 1
    fi
    # shellcheck disable=SC1091
    . "$IDF_PATH/export.sh" >/dev/null
fi

if [ ${#PASS[@]} -gt 0 ]; then
    exec idf.py "${PASS[@]}"
fi

ARGS=()
[ -n "$PORT" ] && ARGS+=(-p "$PORT")
if [ $BUILD_ONLY -eq 1 ]; then
    exec idf.py build
fi
[ $ERASE -eq 1 ] && idf.py "${ARGS[@]}" erase-flash
ARGS+=(build flash)
[ $MONITOR -eq 1 ] && ARGS+=(monitor)
exec idf.py "${ARGS[@]}"
