"""v7.0.2 Phase 2 decoder tests: synthetic 128B events for types 45..54."""
import os
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOW = os.path.join(ROOT, "tools", "kpmmon_show.py")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import kpmmon_show as ks  # noqa: E402


def pack(typ, seq, vals, uid=10167, comm=b"probe"):
    d = b"".join(struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF) for v in vals).ljust(88, b"\0")
    return struct.pack("<QIIIHH16s88s", 0, uid, 100 + seq, seq, typ, 1, comm, d)


EVENTS = [
    (45, [0x7000, 0x1000, 7], "MPROTECT", ["RWX", "0x7000"]),
    (46, [0, 0x2000, 3, 0x22, -1, 0], "MMAP", ["fd=-1", "0x2000"]),
    (47, [5, 0x1234, 0x99], "IOCTL", ["fd=5", "req=0x1234"]),
    (48, [7, 0, 0], "FCNTL", ["F_DUPFD"]),
    (49, [8, 0x70000000, 16], "BIND", ["fd=8", "addrlen=16"]),
    (50, [9, 1, 4, 0], "GETSOCKOPT", ["fd=9", "optname=4"]),
    (51, [10, 16, 0x800], "ACCEPT4", ["fd=10", "flags=0x800"]),
    (52, [0, 0xFF, 0], "SIGPROCMASK", ["SIG_BLOCK", "set=0xff"]),
    (53, [1234, 0, 0, 0], "WAIT4", ["pid=1234"]),
    (54, [1234, 2, 1, 0], "PROCVMREAD", ["pid=1234", "liovcnt=2"]),
]


class TestV702(unittest.TestCase):
    def test_types_registered(self):
        for typ, _vals, name, _needles in EVENTS:
            self.assertEqual(ks.T.get(typ), name)

    def test_decoders(self):
        blob = b"".join(pack(t, i + 1, v) for i, (t, v, _n, _needles) in enumerate(EVENTS))
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob)
            path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "all"],
                                 capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(path)
        for typ, _vals, name, needles in EVENTS:
            self.assertIn(name, out)
            for nd in needles:
                self.assertIn(nd, out, f"type {typ} missing {nd}")

    def test_profile_counts_new_types(self):
        blob = b"".join(pack(t, i + 1, v) for i, (t, v, _n, _needles) in enumerate(EVENTS))
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob)
            path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "--profile"],
                                 capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(path)
        self.assertIn("MPROTECT", out)
        self.assertIn("PROCVMREAD", out)
        self.assertIn("events=10", out)


if __name__ == "__main__":
    unittest.main()
