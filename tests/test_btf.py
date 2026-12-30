#!/usr/bin/env python3
"""BTF typed-decoding unit + integration tests (stdlib only)."""
import os
import struct
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")
sys.path.insert(0, TOOLS)
import btf  # noqa: E402

VMLINUX_FIXTURE = """\
typedef unsigned short __kernel_sa_family_t;
typedef __kernel_sa_family_t sa_family_t;
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef __u16 __be16;
struct in_addr { __be32 s_addr; };
struct sockaddr {
\t__kernel_sa_family_t sa_family;
\tchar sa_data[14];
};
struct sockaddr_in {
\t__kernel_sa_family_t sin_family;
\t__be16 sin_port;
\tstruct in_addr sin_addr;
\tunsigned char __pad[8];
};
struct sockaddr_un {
\t__kernel_sa_family_t sun_family;
\tchar sun_path[108];
};
"""


def make_event(typ, data, seq=1, uid=10167, pid=1234, comm="probe"):
    raw = bytes(data).ljust(88, b"\0")[:88]
    head = struct.pack("<QIIIHH", 1000 + seq, uid, pid, seq, typ, 1)
    comm_b = comm.encode().ljust(16, b"\0")[:16]
    return head + comm_b + raw


class BTFTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        with open(os.path.join(self.d, "vmlinux.h"), "w") as f:
            f.write(VMLINUX_FIXTURE)
        with open(os.path.join(self.d, "kernelrelease.txt"), "w") as f:
            f.write("4.19.325-perf-kebab-scllqk+\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_struct_offsets_and_decode(self):
        b = btf.BTF(self.d, uname="4.19.325-perf-kebab-scllqk+")
        si = b.struct_members("sockaddr_in")
        self.assertEqual([(m[0], m[1], m[3]) for m in si],
                         [("sin_family", 0, 2), ("sin_port", 2, 2),
                          ("sin_addr", 4, 4), ("__pad[8]", 8, 8)])
        su = b.struct_members("sockaddr_un")
        self.assertEqual([(m[0], m[1], m[3]) for m in su],
                         [("sun_family", 0, 2), ("sun_path[108]", 2, 108)])
        blob = struct.pack("<HH4B", 2, 0x1F90, 127, 0, 0, 1)
        out = b.decode_struct("sockaddr_in", blob)
        self.assertEqual(out["sin_family"], 2)
        self.assertEqual(out["sin_port"], 0x1F90)

    def test_anon_union_and_array_dims(self):
        b = btf.BTF(self.d)
        self.assertEqual(b._sizeof("struct sockaddr_in"), 16)
        self.assertEqual(b._sizeof("struct sockaddr_un"), 110)

    def test_kernelrelease_gate(self):
        btf.BTF(self.d, uname="4.19.325-perf-kebab-scllqk+")
        with self.assertRaises(ValueError):
            btf.BTF(self.d, uname="4.19.0-other")
        ok, rel = btf.check_kernelrelease(os.path.join(self.d, "kernelrelease.txt"),
                                          "4.19.325-perf-kebab-scllqk")
        self.assertTrue(ok)
        self.assertEqual(rel, "4.19.325-perf-kebab-scllqk+")

    def test_show_btf_profile_and_connect(self):
        # SOCKET(AF_INET=2, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP=6)
        e1 = make_event(6, struct.pack("<III", 2, 0x80001, 6), seq=1)
        # CONNECT(AF_INET 127.0.0.1:8080)
        e2 = make_event(19, struct.pack("<H", 2) + struct.pack(">H", 8080)
                        + struct.pack("<4B8x", 127, 0, 0, 1)
                        + struct.pack("<i", 3), seq=2)
        bin_path = os.path.join(self.d, "ev.bin")
        with open(bin_path, "wb") as f:
            f.write(e1 + e2)
        show = os.path.join(TOOLS, "kpmmon_show.py")
        r = subprocess.run([sys.executable, show, "--btf", self.d, "--uname",
                            "4.19.325-perf-kebab-scllqk+", bin_path, "--profile"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("BTF=vmlinux.h", r.stdout)
        self.assertIn("SOCK_1|SOCK_CLOEXEC", r.stdout)
        r2 = subprocess.run([sys.executable, show, "--btf", self.d, bin_path,
                             "all", "10167", "99"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("AF_INET(BTF) 127.0.0.1:8080", r2.stdout)

    @unittest.skipUnless(os.environ.get("KPMMON_BTF_DIR"), "set KPMMON_BTF_DIR to run against real BTF")
    def test_real_detached_btf_enums(self):
        b = btf.BTF(os.environ["KPMMON_BTF_DIR"])
        self.assertEqual(b.enum_const("SOCK_STREAM"), 1)
        self.assertEqual(b.enum_const("IPPROTO_TCP"), 6)
        self.assertIsNotNone(b.struct_members("sockaddr_in"))
        o6 = {m[0]: m[3] for m in b.struct_members("sockaddr_in6")}
        self.assertEqual(o6["sin6_addr"], 16)   # 匿名 union 展开 + 数组维度


if __name__ == "__main__":
    unittest.main(verbosity=2)
