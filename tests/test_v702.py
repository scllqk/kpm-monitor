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
    # v7.0.4 Phase 3c: 数据面/向量 IO 钩子
    (56, [11, 0x7000, 0x4000], "SENDMSG", ["fd=11", "flags=0x4000"]),
    (57, [12, 0x8000, 4096, 0, 0x9000, 0xa000], "RECVFROM", ["fd=12", "len=4096"]),
    (58, [13, 0xb000, 0], "RECVMSG", ["fd=13", "msg=0xb000"]),
    (59, [14, 0xc000, 3], "READV", ["fd=14", "iovcnt=3"]),
    (60, [15, 0xd000, 2, 4096], "PREADV", ["fd=15", "off=4096"]),
    (61, [16, 0xe000, 2, 8192, 0], "PREADV2", ["fd=16", "flags=0x0"]),
    (62, [17, 3, 0, 65536], "SENDFILE", ["out_fd=17", "in_fd=3"]),
    (63, [18, 0, 19, 0, 4096, 0], "SPLICE", ["fd_in=18", "fd_out=19"]),
    (64, [20, 0, 21, 0, 8192, 0], "COPY_FILE_RANGE", ["fd_in=20", "len=8192"]),
    (65, [22, 0xf000, 0x10000], "GETSOCKNAME", ["fd=22", "addr=0xf000"]),
    (66, [23, 0x11000, 0x12000], "GETPEERNAME", ["fd=23", "addr=0x11000"]),
    (67, [7 | (1 << 32)], "FULL_META", ["fd=7", "stream=1"]),
    (68, [1234, 2, 1, 0], "PROCVMWRITE", ["pid=1234", "liovcnt=2"]),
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
        self.assertIn(f"events={len(EVENTS)}", out)


class TestCompatTag(unittest.TestCase):
    """v7.0.9: type bit15 = 32 位 compat 任务；宿主掩码解码并打 [32b]。"""

    def test_bit15_masked_and_marked(self):
        raw = pack(0x8000 | 1, 1, [])   # OPENAT tagged compat
        raw = raw[:40] + b"/proc/self/status".ljust(88, b"\0")
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(raw)
            path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "all"],
                                 capture_output=True, text=True, check=True).stdout
            js = subprocess.run([sys.executable, SHOW, path, "all", "--jsonl"],
                                capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(path)
        self.assertIn("OPENAT", out)
        self.assertIn("/proc/self/status", out)
        self.assertIn("[32b]", out)
        self.assertIn('"compat": true', js)


class TestReadFull(unittest.TestCase):
    def _ev(self, seq, off, chunk, data):
        d = struct.pack("<iiQII", 7, len(data), off, chunk, 0) + data.ljust(64, b"\0")
        return struct.pack("<QIIIHH16s88s", 0, 10167, 300, seq, 55, 1, b"cat", d)

    def test_decoder_and_reassembly(self):
        blob = b"TracerPid:\t0\nName:\tcat\n" + b"X" * 40
        nchunks = (len(blob) + 63) // 64
        evs = b"".join(self._ev(i + 1, i * 64, i, blob[i * 64:(i + 1) * 64])
                       for i in range(nchunks))
        # type 23 READ 提供 fd=7 -> 路径映射（seq 连续，保证 128B stride 探测）
        rd = struct.pack("<ii", 7, len(blob)) + b"/proc/self/status"
        evs += struct.pack("<QIIIHH16s88s", 0, 10167, 300, nchunks + 1, 23, 1, b"cat",
                           rd.ljust(88, b"\0"))
        # FULL_META(67): stream 路径元数据
        fdmeta = struct.pack("<iI", 7, 0) + b"/data/local/tmp/meta.bin"
        evs += struct.pack("<QIIIHH16s88s", 0, 10167, 300, nchunks + 2, 67, 1, b"cat",
                           fdmeta.ljust(88, b"\0"))
        # cap 标记块（len=0, flags bit31）用于截断提示
        capd = struct.pack("<iiQII", 7, 0, 128, 0, 0x80000000).ljust(88, b"\0")
        evs += struct.pack("<QIIIHH16s88s", 0, 10167, 300, nchunks + 3, 55, 1, b"cat", capd)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(evs)
            path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "all"],
                                 capture_output=True, text=True, check=True).stdout
            self.assertIn("READ_FULL", out)
            self.assertIn("off=0", out)
            with tempfile.TemporaryDirectory() as td:
                env = dict(os.environ, KPMMON_READ_OUT=td)
                out2 = subprocess.run([sys.executable, SHOW, path, "read"],
                                      capture_output=True, text=True, check=True,
                                      env=env).stdout
                self.assertIn("TracerPid", out2)
                self.assertIn("path=/data/local/tmp/meta.bin", out2)
                self.assertIn("sha256=", out2)
                self.assertIn("[TRUNCATED] fullcap reached at off=128", out2)
                raw = open(os.path.join(td, "300_7_0.bin"), "rb").read()
                self.assertEqual(raw[:len(blob)], blob)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()


class TestV711(unittest.TestCase):
    def _ev(self, typ, seq, payload, pid=4242):
        d = payload.ljust(88, b"\0")
        return struct.pack("<QIIIHH16s88s", 0, 10167, pid, seq, typ, 1, b"probe", d)

    def test_stack_ext_merge_and_maps_filter(self):
        frames7 = [0x1000 + i * 16 for i in range(7)]
        p41 = struct.pack("<iIQQ", 1, 4242, 0x1000, 0x1000) + struct.pack("<7Q", *frames7)
        p41 += bytes([7, 0]) + b"\0" * 6
        extra = [0x2000, 0x2010]
        p69 = struct.pack("<iI", 1, 2) + struct.pack("<10Q", *(extra + [0] * 8))
        blob = self._ev(41, 1, p41) + self._ev(69, 2, p69)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob); path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "all"],
                                 capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(path)
        self.assertIn("count=9", out)
        self.assertIn("0x2010", out)

    def test_content_range_decoder(self):
        p = struct.pack("<iiQQ", 5, 1, 4096, 8192) + b"/data/local/tmp/x.bin"
        blob = self._ev(70, 1, p)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob); path = f.name
        try:
            out = subprocess.run([sys.executable, SHOW, path, "all"],
                                 capture_output=True, text=True, check=True).stdout
        finally:
            os.unlink(path)
        self.assertIn("op=sendfile", out)
        self.assertIn("offset=4096", out)
        self.assertIn("path=/data/local/tmp/x.bin", out)

    def test_types_removed_openat2_kcmp(self):
        self.assertNotIn(24, ks.T)
        self.assertNotIn(39, ks.T)
        self.assertEqual(ks.T.get(69), "STACK_EXT")
        self.assertEqual(ks.T.get(70), "CONTENT_RANGE")


class TestV712SeqWrap(unittest.TestCase):
    def _ev(self, typ, seq, ts, payload=b"", pid=4242):
        d = payload.ljust(88, b"\0")
        return struct.pack("<QIIIHH16s88s", ts, 10167, pid, seq, typ, 1, b"probe", d)

    def test_cross_file_wrap_order(self):
        f1 = self._ev(15, 0xFFFFFFF0, 100, b"life1") + self._ev(15, 0xFFFFFFF5, 110, b"life2")
        f2 = self._ev(15, 3, 200, b"life3") + self._ev(15, 9, 210, b"life4")
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "a.bin"); p2 = os.path.join(td, "b.bin")
            open(p1, "wb").write(f1); open(p2, "wb").write(f2)
            evs, dupes, strides = ks.load_events([p2, p1])   # 传入顺序故意反着
            self.assertEqual([e.seq for e in evs],
                             [0xFFFFFFF0, 0xFFFFFFF5, (1 << 32) + 3, (1 << 32) + 9])
