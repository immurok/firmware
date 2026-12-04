#!/usr/bin/env python3
"""hostsim 上位机驱动：发命令、收 JSON 事件、等事件。

交互：
    ./hostsim.py -p /dev/ttyACM0                    # 敲命令，事件实时打印
一次性：
    ./hostsim.py -p /dev/ttyACM0 "preset macos27" "status"
脚本里用：
    from hostsim import HostSim
    with HostSim("/dev/ttyACM0") as hs:
        hs.cmd("mode reject")
        ev = hs.wait("req", timeout=10)             # 等固件来要参数
        ev = hs.wait("params", timeout=5, lat=20)   # 等某组参数生效

只用标准库（termios），Linux / macOS 可用；不依赖 pyserial。
"""
import argparse
import collections
import glob
import json
import os
import select
import sys
import termios
import threading
import time


class HostSimError(Exception):
    pass


class HostSim:
    def __init__(self, port=None, echo=False):
        self.port = port or self.find_port()
        self.echo = echo                 # True 时把每个事件打印到 stderr
        self._fd = os.open(self.port, os.O_RDWR | os.O_NOCTTY)
        self._raw_mode(self._fd)
        self._events = collections.deque()
        self._cv = threading.Condition()
        self._stop = False
        self._buf = b""
        self._rx = threading.Thread(target=self._rx_loop, daemon=True)
        self._rx.start()

    @staticmethod
    def find_port():
        cands = sorted(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*")
                       + glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/cu.usbserial*"))
        if len(cands) != 1:
            raise HostSimError("找到 %d 个串口 %s，请用 -p 指定" % (len(cands), cands))
        return cands[0]

    @staticmethod
    def _raw_mode(fd):
        a = termios.tcgetattr(fd)
        a[0] = 0                                             # iflag
        a[1] = 0                                             # oflag
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # cflag
        a[3] = 0                                             # lflag
        a[4] = a[5] = termios.B115200
        a[6][termios.VMIN] = 1
        a[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, a)

    def close(self):
        self._stop = True
        self._rx.join(timeout=1)
        os.close(self._fd)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _rx_loop(self):
        while not self._stop:
            r, _, _ = select.select([self._fd], [], [], 0.2)
            if not r:
                continue
            try:
                chunk = os.read(self._fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            self._buf += chunk
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                self._on_line(line.decode("utf-8", "replace").strip())

    def _on_line(self, line):
        if not line.startswith("{"):
            return                       # ESP-IDF 自己的日志行等，不是协议内容
        try:
            ev = json.loads(line)
        except ValueError:
            return
        if not isinstance(ev, dict) or "ev" not in ev:
            return
        if self.echo:
            print(line, file=sys.stderr, flush=True)
        with self._cv:
            self._events.append(ev)
            self._cv.notify_all()

    @staticmethod
    def _match(ev, name, match):
        if name is not None and ev.get("ev") != name:
            return False
        return all(ev.get(k) == v for k, v in match.items())

    def wait(self, name=None, timeout=5.0, **match):
        """等下一个符合条件的事件并返回；它之前的事件一并丢弃。超时抛 HostSimError。

        name 是事件名（"req" / "params" / "connected" ...），match 是字段等值条件。
        """
        deadline = time.monotonic() + timeout
        with self._cv:
            while True:
                while self._events:
                    ev = self._events.popleft()
                    if self._match(ev, name, match):
                        return ev
                left = deadline - time.monotonic()
                if left <= 0:
                    raise HostSimError("等 %s %s 超时（%.1fs）" % (name, match or "", timeout))
                self._cv.wait(left)

    def expect_none(self, name, duration, **match):
        """duration 秒内不应出现该事件；出现了抛 HostSimError。其余事件丢弃。"""
        try:
            ev = self.wait(name, timeout=duration, **match)
        except HostSimError:
            return
        raise HostSimError("不该出现的事件: %s" % json.dumps(ev))

    def drain(self):
        """取走并返回目前积压的全部事件。"""
        with self._cv:
            evs = list(self._events)
            self._events.clear()
        return evs

    def cmd(self, line, timeout=3.0):
        """发一条命令，等它的 ok/err。

        返回 ok 之前收到的事件列表（status / policy / dev 这类数据事件就在里面）。
        err 抛 HostSimError。注意：命令发出前积压的事件会被清掉。
        """
        name = line.split()[0]
        self.drain()
        os.write(self._fd, (line.strip() + "\n").encode())
        got = []
        deadline = time.monotonic() + timeout
        with self._cv:
            while True:
                while self._events:
                    ev = self._events.popleft()
                    if ev.get("cmd") == name and ev["ev"] == "ok":
                        return got
                    if ev.get("cmd") == name and ev["ev"] == "err":
                        raise HostSimError("%r -> %s" % (line, ev.get("code")))
                    got.append(ev)
                left = deadline - time.monotonic()
                if left <= 0:
                    raise HostSimError("%r 没有回应" % line)
                self._cv.wait(left)


def main():
    ap = argparse.ArgumentParser(description="hostsim 串口控制台")
    ap.add_argument("-p", "--port", help="串口设备（只有一个候选时可省）")
    ap.add_argument("commands", nargs="*", help="要发的命令；不给则进入交互")
    args = ap.parse_args()

    with HostSim(args.port, echo=True) as hs:
        if args.commands:
            failed = False
            for c in args.commands:
                try:
                    hs.cmd(c)
                except HostSimError as e:
                    print("ERR", e, file=sys.stderr)
                    failed = True
            time.sleep(0.2)
            return 1 if failed else 0
        print("hostsim @ %s — 敲 help 看命令，Ctrl-D 退出" % hs.port, file=sys.stderr)
        for line in sys.stdin:
            if line.strip():
                os.write(hs._fd, (line.strip() + "\n").encode())
        return 0


if __name__ == "__main__":
    sys.exit(main())
