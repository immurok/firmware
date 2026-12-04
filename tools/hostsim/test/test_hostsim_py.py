#!/usr/bin/env python3
"""hostsim.py 的自测：用伪终端冒充板子，不需要硬件。

    python3 test/test_hostsim_py.py
"""
import os
import pty
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from hostsim import HostSim, HostSimError  # noqa: E402


class FakeBoard:
    """读命令行，按脚本回事件。"""

    def __init__(self):
        self.master, slave = pty.openpty()
        self.port = os.ttyname(slave)
        self._slave = slave
        self.seen = []
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def send(self, text):
        os.write(self.master, text.encode())

    def _loop(self):
        buf = b""
        while True:
            try:
                chunk = os.read(self.master, 256)
            except OSError:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self._on_cmd(line.decode().strip())

    def _on_cmd(self, line):
        self.seen.append(line)
        name = line.split()[0]
        if name == "status":
            self.send('{"ev":"status","t":1,"state":"idle"}\n')
            self.send('{"ev":"ok","t":1,"cmd":"status"}\n')
        elif name == "bogus":
            self.send('{"ev":"err","t":1,"cmd":"bogus","code":"unknown_cmd"}\n')
        elif name == "silent":
            pass
        else:
            self.send('{"ev":"ok","t":1,"cmd":"%s"}\n' % name)


class HostSimTest(unittest.TestCase):
    def setUp(self):
        self.board = FakeBoard()
        self.hs = HostSim(self.board.port)

    def tearDown(self):
        self.hs.close()

    def test_cmd_ok_returns_data_events(self):
        got = self.hs.cmd("status")
        self.assertEqual([e["ev"] for e in got], ["status"])
        self.assertEqual(got[0]["state"], "idle")
        self.assertEqual(self.board.seen, ["status"])

    def test_cmd_err_raises(self):
        with self.assertRaises(HostSimError) as cm:
            self.hs.cmd("bogus")
        self.assertIn("unknown_cmd", str(cm.exception))

    def test_cmd_timeout(self):
        with self.assertRaises(HostSimError):
            self.hs.cmd("silent", timeout=0.3)

    def test_wait_matches_fields_and_skips_noise(self):
        self.board.send("I (123) boot: not json\n")
        self.board.send('{"ev":"params","t":5,"lat":0,"to_ms":6000}\n')
        self.board.send('{"ev":"params","t":9,"lat":20,"to_ms":6000}\n')
        ev = self.hs.wait("params", timeout=2, lat=20)
        self.assertEqual(ev["t"], 9)

    def test_wait_timeout(self):
        with self.assertRaises(HostSimError):
            self.hs.wait("req", timeout=0.2)

    def test_split_line_reassembled(self):
        self.board.send('{"ev":"req","t":7,')
        self.board.send('"n":1}\n')
        self.assertEqual(self.hs.wait("req", timeout=2)["n"], 1)

    def test_expect_none(self):
        self.hs.expect_none("req", 0.2)
        self.board.send('{"ev":"req","t":7,"n":1}\n')
        with self.assertRaises(HostSimError):
            self.hs.expect_none("req", 1.0)


if __name__ == "__main__":
    unittest.main()
