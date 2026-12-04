#!/usr/bin/env python3
"""场景：复现「短 supervision timeout 的睡眠禁止计数泄漏」（掉电快），并验证修复。

    ./sleep_leak.py leak    [-p PORT] [-n 2]   # 照 macOS 的真实序列制造泄漏，然后等你量电流
    ./sleep_leak.py control [-p PORT]          # 对照：同样的稳态，不制造泄漏
    ./sleep_leak.py giveup  [-p PORT] [-w 300] [-s "15 4 720"]  # 主机改成短 timeout 后拒绝改回，看固件放不放手

被测逻辑在固件 Profile/hiddev.c 的参数更新回调。1.9.0 及之前：
  - 每次更新后 timeout < PARAM_OK_CONN_TIMEOUT(2000ms) → g_sleep_inhibit++
  - 每次更新后 timeout >= 2000ms                       → g_sleep_inhibit--（只减一次）
主机连续两次给短 timeout（中间没有恢复）再恢复一次，计数剩 1，设备不再睡眠直到断开。

leak 照用户 App 日志里的真实序列做（2026-11-30 12:41:44 等多处）：
    稳态 60ms / 20 / 6000ms
    → 主机改成 11.25ms / 4 / 720ms
    → 主机紧接着改成 15ms / 4 / 720ms
    → 固件自己请求改回，主机接受 → 60ms / 20 / 6000ms
固件一步恢复到 latency 20 的那一轮（日志里就是这样），有 bug 的固件计数加 1；
分两步恢复（先 latency 0 再 20）的那一轮两加两减，不泄漏，脚本不计数。
-n 是要凑够的泄漏轮数（日志里一条连接上见过 2 轮），最多试 n+4 轮。
leak 和 control 最后的链路参数相同（60ms / 20 / 6000ms），差别只在设备睡不睡，
两次电流读数可以直接比。实测（2026-12-01）：正常约 38µA，泄漏 5.5mA。

giveup 测的是另一条路：正常谈到 6000ms 后，主机把参数改成短 timeout 并拒绝一切请求。
默认用 macOS 重置时给的那组 15ms / latency 4 / 720ms，-s 可换。
  - 没有「放弃协商即释放」的固件：持有没有出口，一直不睡（mA 级）
  - 有的固件（timeout_hold_policy.h）：请求被拒后释放，在 720ms 链路上照常睡
    （2026-12-01 实测，修复固件 1863dd：15ms / latency 4 约 225µA，15ms / latency 0 约 950µA；
     不睡是 5.5mA 以上）
同时盯着链路 -w 秒（默认 300），期间断连即 FAIL —— 「短超时下睡眠不会断连」是修复的前提。

脚本只负责把设备带到那个状态，电流要你自己量。被测设备必须是未配对状态并在广播。
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from hostsim import HostSim, HostSimError  # noqa: E402

MAC_RESET = ["11.25 4 720", "15 4 720"]     # macOS 连发的两次短 timeout


def connect_steady(hs):
    """有求必应地连上，等固件走完两阶段协商，停在 60ms / 20 / 6000ms。"""
    hs.cmd("auto off")
    try:
        hs.cmd("disconnect")
        hs.wait("disconnected", timeout=5)
    except HostSimError:
        pass
    hs.cmd("preset normal")
    hs.cmd("connect")
    ev = hs.wait("connected", timeout=25)
    print("connected %s" % ev["mac"])
    print("等固件走完两阶段协商（约 35 秒）…")
    ev = hs.wait("params", timeout=60, lat=20, to_ms=6000)
    print("ok    稳态 itvl=%sms lat=%s to=%sms" % (ev["itvl_ms"], ev["lat"], ev["to_ms"]))
    return ev


def leak_round(hs, k):
    for p in MAC_RESET:
        hs.cmd("update " + p)
        ev = hs.wait("params", timeout=8)
        if ev["status"] != 0 or ev["to_ms"] != 720:
            print("FAIL  第 %d 轮：update %s 没有按预期生效: %s" % (k, p, ev))
            return None
        print("ok    第 %d 轮：主机改成 itvl=%sms lat=%s to=%sms" % (k, ev["itvl_ms"], ev["lat"], ev["to_ms"]))
    try:
        req = hs.wait("req", timeout=20)
        ev = hs.wait("params", timeout=8, to_ms=6000)
    except HostSimError as e:
        print("FAIL  第 %d 轮：固件没有把参数谈回来: %s" % (k, e))
        return None
    print("ok    第 %d 轮：固件请求 lat=%s to=%sms → 恢复 itvl=%sms lat=%s to=%sms" %
          (k, req["lat"], req["to_ms"], ev["itvl_ms"], ev["lat"], ev["to_ms"]))
    if ev["lat"] != 20:
        # 固件分两步恢复（先 latency 0 再升 20）：多一次「好参数」回调，两加两减，
        # 这一轮在有 bug 的固件上也不泄漏。刚走完首次协商后的第一轮常见。
        try:
            ev = hs.wait("params", timeout=45, lat=20, to_ms=6000)
        except HostSimError:
            print("FAIL  第 %d 轮：没有回到 latency 20" % k)
            return None
        print("      第 %d 轮：分两步恢复（随后升到 lat=%s），这一轮不计泄漏" % (k, ev["lat"]))
        return 0
    return 1


def hold(hs):
    print("链路停在 60ms / latency 20 / 6000ms。等 10 秒让它稳定，然后量 1 分钟平均电流。")
    print("（保持连接；量完按 Ctrl+C。断开会把计数清零。）")
    try:
        while True:
            ev = hs.wait(None, timeout=3600)
            if ev["ev"] == "disconnected":
                print("FAIL  链路断了: reason=%s hci=%s" % (ev["reason"], ev["hci"]))
                return 1
            if ev["ev"] == "params":
                print("注意  参数又变了: itvl=%sms lat=%s to=%sms" % (ev["itvl_ms"], ev["lat"], ev["to_ms"]))
    except (KeyboardInterrupt, HostSimError):
        return 0


def giveup(hs, watch_s, short):
    hs.cmd("auto off")
    try:
        hs.cmd("disconnect")
        hs.wait("disconnected", timeout=5)
    except HostSimError:
        pass
    hs.cmd("preset normal")            # 先有求必应，让固件把超时谈到 6000ms
    hs.cmd("connect")
    ev = hs.wait("connected", timeout=25)
    print("connected %s" % ev["mac"])
    ev = hs.wait("params", timeout=15, to_ms=6000)
    print("ok    固件谈到 itvl=%sms lat=%s to=%sms" % (ev["itvl_ms"], ev["lat"], ev["to_ms"]))

    hs.cmd("fix " + short)             # 模式切 reject + 立即改参数
    ev = hs.wait("params", timeout=8)
    if ev["status"] != 0 or ev["to_ms"] >= 2000:
        print("FAIL  参数没有按预期生效: %s" % ev)
        return 1
    print("ok    主机改成 itvl=%sms lat=%s to=%sms，此后拒绝一切请求" %
          (ev["itvl_ms"], ev["lat"], ev["to_ms"]))
    print("\n等 30 秒（让固件请求、被拒、放手），然后量 1 分钟平均电流。")
    print("同时观察链路 %d 秒，期间不要断开；想提前结束按 Ctrl+C。\n" % watch_s)

    t0 = time.monotonic()
    reqs = 0
    try:
        while time.monotonic() - t0 < watch_s:
            try:
                ev = hs.wait(None, timeout=1.0)
            except HostSimError:
                continue
            el = time.monotonic() - t0
            if ev["ev"] == "req":
                reqs += 1
                print("  +%5.1fs  固件请求 #%d（lat=%s to=%sms）→ %s" %
                      (el, reqs, ev["lat"], ev["to_ms"], ev["rsp"]))
            elif ev["ev"] == "params":
                print("  +%5.1fs  参数变了: itvl=%sms lat=%s to=%sms" %
                      (el, ev["itvl_ms"], ev["lat"], ev["to_ms"]))
            elif ev["ev"] == "disconnected":
                print("FAIL  +%.1fs 链路断了: reason=%s hci=%s（8 = 监督超时）" %
                      (el, ev["reason"], ev["hci"]))
                return 1
    except KeyboardInterrupt:
        pass
    el = time.monotonic() - t0
    print("\nPASS  %.0f 秒内链路没断；固件共请求 %d 次，全部被拒。" % (el, reqs))
    print("电流判读：1mA 以下 = 已放手、正常睡眠（实测 15ms/lat 4 约 225µA，15ms/lat 0 约 950µA）；5mA 以上 = 还在持有、没睡。")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["leak", "control", "giveup"])
    ap.add_argument("-p", "--port")
    ap.add_argument("-n", type=int, default=2, help="leak 要凑够几轮泄漏序列（每轮有 bug 的固件计数 +1）")
    ap.add_argument("-w", type=int, default=300, help="giveup 观察链路多少秒")
    ap.add_argument("-s", "--short", default="15 4 720",
                    help="giveup 用的短 timeout 参数：interval_ms latency timeout_ms（timeout 须 < 2000）")
    args = ap.parse_args()

    with HostSim(args.port) as hs:
        if args.scenario == "giveup":
            return giveup(hs, args.w, args.short)
        connect_steady(hs)
        if args.scenario == "leak":
            n = max(1, args.n)
            leaks = 0
            for k in range(1, n + 5):
                r = leak_round(hs, k)
                if r is None:
                    print("FAIL  这次结果不能用")
                    return 1
                leaks += r
                if leaks >= n:
                    break
                time.sleep(2.0)
            if leaks < n:
                print("FAIL  试了 %d 轮只凑到 %d 轮泄漏序列，这次结果不能用" % (k, leaks))
                return 1
            print("\n共 %d 轮，其中 %d 轮是「两次短 timeout + 一步恢复」：有 bug 的固件计数剩 %d，不再睡眠。"
                  % (k, leaks, leaks))
        else:
            print("\n对照：没有制造泄漏。")
        return hold(hs)


if __name__ == "__main__":
    sys.exit(main())
