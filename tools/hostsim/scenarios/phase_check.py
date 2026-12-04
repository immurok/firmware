#!/usr/bin/env python3
"""示例场景：核对固件的两阶段参数协商和「主机不回应」时的收手行为。

    ./phase_check.py two_phase [-p PORT]
    ./phase_check.py ignore    [-p PORT]

期望值来自固件源码（firmware/APP/hidkbd.c、APP/include/hidkbd.h）：
  - 请求内容：interval 30–60ms、timeout 6000ms；Phase 1 latency=0，Phase 2 latency=20
  - 建链后 ~1s 发第一次（START_PARAM_UPDATE_EVT_DELAY）
  - Phase 1 无回应时每 5s 重发，最多 PARAM_UPDATE_PHASE1_MAX=6 次
  - Phase 1 被接受后 30s 发 Phase 2（PARAM_UPDATE_RETRY_DELAY）
固件改了这些常数，这里要跟着改。被测设备必须是未配对状态并在广播。
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from hostsim import HostSim, HostSimError  # noqa: E402


def fresh_connect(hs, preset):
    hs.cmd("auto off")
    try:
        hs.cmd("disconnect")
        hs.wait("disconnected", timeout=5)
    except HostSimError:
        pass                                    # 本来就没连着
    hs.cmd("preset " + preset)
    hs.cmd("connect")
    ev = hs.wait("connected", timeout=25)
    print("connected %s  itvl=%sms lat=%s to=%sms" % (ev["mac"], ev["itvl_ms"], ev["lat"], ev["to_ms"]))


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    return bool(cond)


def two_phase(hs):
    fresh_connect(hs, "normal")
    ok = True

    r1 = hs.wait("req", timeout=8)
    ok &= check(r1["lat"] == 0 and r1["to_ms"] == 6000,
                "Phase 1 请求 latency=0 timeout=6000ms（dt=%dms，实际 lat=%s to=%s）"
                % (r1["dt"], r1["lat"], r1["to_ms"]))
    p1 = hs.wait("params", timeout=5)
    ok &= check(p1["status"] == 0 and p1["to_ms"] == 6000 and p1["lat"] == 0,
                "Phase 1 生效 itvl=%sms lat=%s to=%sms" % (p1["itvl_ms"], p1["lat"], p1["to_ms"]))

    r2 = hs.wait("req", timeout=40)
    gap = r2["dt"] - p1["dt"]
    ok &= check(r2["lat"] == 20 and r2["to_ms"] == 6000,
                "Phase 2 请求 latency=20（距 Phase 1 生效 %dms，期望 ~30000）" % gap)
    p2 = hs.wait("params", timeout=5)
    ok &= check(p2["status"] == 0 and p2["lat"] == 20,
                "Phase 2 生效 itvl=%sms lat=%s to=%sms" % (p2["itvl_ms"], p2["lat"], p2["to_ms"]))

    try:
        hs.expect_none("req", 40)
        ok &= check(True, "Phase 2 之后 40s 内不再请求")
    except HostSimError as e:
        ok &= check(False, "Phase 2 之后还在请求: %s" % e)
    return ok


def ignore(hs):
    fresh_connect(hs, "ignore")
    ok = True
    reqs = []
    try:
        while True:
            reqs.append(hs.wait("req", timeout=12))
            print("  req #%d dt=%dms lat=%s" % (reqs[-1]["n"], reqs[-1]["dt"], reqs[-1]["lat"]))
    except HostSimError:
        pass                                    # 12s 没有新请求：固件收手了
    ok &= check(len(reqs) == 6, "不回应时共请求 %d 次（期望 PARAM_UPDATE_PHASE1_MAX=6）" % len(reqs))
    gaps = [b["dt"] - a["dt"] for a, b in zip(reqs, reqs[1:])]
    ok &= check(all(4500 <= g <= 5500 for g in gaps), "重发间隔 %s ms（期望 ~5000）" % gaps)
    st = [e for e in hs.cmd("status") if e["ev"] == "status"][0]
    ok &= check(st["state"] in ("ready", "encrypted", "connected"), "链路仍然保持（%s）" % st["state"])
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["two_phase", "ignore"])
    ap.add_argument("-p", "--port")
    args = ap.parse_args()
    with HostSim(args.port) as hs:
        good = {"two_phase": two_phase, "ignore": ignore}[args.scenario](hs)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
