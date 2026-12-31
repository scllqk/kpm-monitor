#!/usr/bin/env python3
"""kpm-monitor tools 自测（纯 synthetic 128B 夹具，不接触真实设备）

运行:
  python3 tools/test_kpmmon.py               # 校验夹具并跑全部用例
  python3 tools/test_kpmmon.py --regen-fixtures   # 重新生成 tools/fixtures/*
"""
import os, sys, struct, json, subprocess, shutil, tempfile, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
SHOW = os.path.join(HERE, "kpmmon_show.py")
HOST = os.path.join(HERE, "kpmmon.py")

UID, PID, TID, COMM = 10196, 3001, 3002, "target.app"
PC1, LR1, PC2, LR2 = 0x7a001234, 0x7b000100, 0x7a002345, 0x7b000200

def ev(seq, typ, data=b"", n=0, ts=None, uid=UID, pid=PID, comm=COMM):
    assert len(data) <= 88, len(data)
    return (struct.pack("<QIIIHH", (1000 + seq) if ts is None else ts,
                        uid, pid, seq, typ, n)
            + comm.encode().ljust(16, b"\0") + data.ljust(88, b"\0"))

def path_ev(seq, typ, path, **kw):
    return ev(seq, typ, path.encode(), **kw)

def path_ret(seq, orig_type, ret, path, mask=0, **kw):
    return ev(seq, 30, struct.pack("<iqi", orig_type, ret, mask) + path.encode(), **kw)

def caller_ev(seq, tag, pc, lr, path, **kw):
    return ev(seq, 40, struct.pack("<iQQ", tag, 0, 0)[:8]
              + struct.pack("<QQ", pc, lr) + path.encode(), **kw)

def stack_ev(seq, tag, spid, pc, lr, frames, **kw):
    d = (struct.pack("<iIQQ", tag, spid, pc, lr)
         + struct.pack("<7Q", *(list(frames) + [0] * (7 - len(frames))))
         + bytes([min(len(frames), 7)]))
    return ev(seq, 41, d, **kw)

def clone_ret_ev(seq, child, parent, flags, **kw):
    return ev(seq, 42, struct.pack("<iiQ", child, parent, flags), **kw)

def mincore_ev(seq, addr, length, **kw):
    return ev(seq, 43, struct.pack("<QQ", addr, length), **kw)

def pidfd_signal_ev(seq, pidfd, sig, flags, **kw):
    return ev(seq, 44, struct.pack("<iii", pidfd, sig, flags), **kw)

V6_UID, V6_PID, V6_CHILD, V6_THREAD, V6_COMM = 20001, 4100, 4101, 4102, "probe.app"
V6_FRQ = 24000000
V6_T0 = 1767080000.0
CLONE_THREAD_FLAG = 0x00010000

def v6_cycles(step):
    """每步 5ms = 120000 cycles @ 24MHz。"""
    return V6_FRQ // 200 * step

def V6_EVENTS():
    k = dict(uid=V6_UID, pid=V6_PID, comm=V6_COMM)
    c = dict(uid=V6_UID, pid=V6_CHILD, comm=V6_COMM)
    e = {}
    e[1] = ev(1, 15, b"v6.0.0-init ts=cntvct cntfrq", ts=v6_cycles(1), **k)
    e[2] = clone_ret_ev(2, V6_CHILD, V6_PID, 0x01200000, ts=v6_cycles(2), **k)
    e[3] = path_ev(3, 5, "/data/app/probe.app", ts=v6_cycles(3), **c)
    e[4] = path_ev(4, 3, "/system/lib64/libfrida.so", ts=v6_cycles(4), **c)
    e[5] = path_ret(5, 3, 0, "/system/lib64/libfrida.so", ts=v6_cycles(5), **c)
    e[6] = caller_ev(6, 3, PC1, LR1, "/system/lib64/libfrida.so", ts=v6_cycles(6), **c)
    e[7] = stack_ev(7, 3, V6_CHILD, PC1, LR1, [PC2, LR2, 0x7a003000], ts=v6_cycles(7), **c)
    e[8] = path_ret(8, 1, -2, "/proc/self/maps", ts=v6_cycles(8), **c)
    e[9] = mincore_ev(9, 0x7a000000, 0x2000, ts=v6_cycles(9), **c)
    e[10] = pidfd_signal_ev(10, 7, 9, 0, ts=v6_cycles(10), **c)
    e[11] = ev(11, 9, struct.pack("<iiIQQQQ", V6_CHILD, V6_CHILD, 9, PC1, LR1,
                                  0x7ff0000100, 0x7ff0000080), ts=v6_cycles(11), **c)
    e[12] = ev(12, 12, struct.pack("<i", 9), ts=v6_cycles(12), **c)
    e[13] = path_ev(13, 3, "/proc/self/status", ts=v6_cycles(13), **c)
    e[14] = path_ev(14, 3, "/proc/self/status", ts=v6_cycles(14), **c)
    e[15] = clone_ret_ev(15, V6_THREAD, V6_CHILD, CLONE_THREAD_FLAG,
                         ts=v6_cycles(15), **c)
    e[16] = path_ev(16, 3, "/proc/self/status", ts=v6_cycles(16),
                    uid=V6_UID, pid=V6_THREAD, comm=V6_COMM)
    return e

def collapse_events():
    k = dict(uid=V6_UID, pid=V6_PID, comm=V6_COMM)
    return (path_ev(1, 3, "/proc/self/status", ts=v6_cycles(1), **k)
            + path_ev(2, 3, "/proc/self/status", ts=v6_cycles(2), **k)
            + path_ev(3, 3, "/proc/self/status", ts=v6_cycles(3), **k)
            + path_ev(4, 3, "/proc/self/maps", ts=v6_cycles(4), **k))

def kill_ev(seq, sig, pc, lr, fp=0x7ff0000100, sp=0x7ff0000080):
    return ev(seq, 9, struct.pack("<iiIQQQQ", PID, TID, sig, pc, lr, fp, sp))

def EVENTS():
    e = {}
    e[1] = path_ev(1, 3, "/system/lib64/libfrida.so")
    e[2] = path_ret(2, 1, -2, "/proc/self/maps")
    e[3] = path_ret(3, 1, 0, "/proc/self/status")
    e[4] = path_ev(4, 1, "/proc/self/status")
    e[5] = ev(5, 27, struct.pack("<iiQ", 7, 64, 0) + b"/proc/\0"
              + b"TracerPid:\t0\nUid:\t10196\n".ljust(64, b"\0"))
    e[6] = caller_ev(6, 1, PC1, LR1, "/proc/self/maps")
    e[7] = caller_ev(7, 3, PC1, LR1, "/proc/self/status")
    e[8] = kill_ev(8, 9, PC1, LR1)
    e[9] = ev(9, 12, struct.pack("<i", 9))
    e[10] = ev(10, 37, struct.pack("<iQQ", 4, 0, 0))
    e[11] = path_ev(11, 3, "/system/lib64/libmagisk.so")
    e[12] = path_ret(12, 3, 0, "/data/adb/modules")
    e[13] = caller_ev(13, 22, PC2, LR2, "/proc/self/status")
    e[14] = path_ev(14, 1, "/proc/self/maps")
    e[15] = ev(15, 32, struct.pack("<i4xQ", 11, PC2))
    e[16] = kill_ev(16, 15, PC2, LR2)
    e[17] = caller_ev(17, 2, PC2, LR2, "/proc/self/task")
    for s, t in ((20, 10), (21, 11), (22, 13), (23, 14)):
        e[s] = ev(s, t, struct.pack("<iiIQQQQ", PID, TID, 9, PC1, LR1,
                                    0x7ff0000100, 0x7ff0000080))
    e[24] = caller_ev(24, 4, PC1, LR1, "/proc/self/task")
    e[25] = caller_ev(25, 5, PC2, LR2, "/proc/self/status")
    return e

MAPS_TXT = """7a000000-7a020000 r-xp 00001000 07:01 12345  '/data/app/base.apk!/lib/arm64-v8a/libfoo.so'
7a020000-7a030000 r--p 00000000 07:01 12345  /data/app/base.apk!/lib/arm64-v8a/libfoo.so
7b000000-7b040000 r-xp 00000000 07:01 99  /apex/com.android.runtime/lib64/bionic/libc.so
7ff0000000-7ff1000000 ---p 00000000 00:00 0  [anon:stack]
"""

TOMBSTONE_TXT = """pid: 3001, tid: 3002, name: target.app
backtrace:
    #00 pc '0000000000002234'  '/data/app/base.apk!/lib/arm64-v8a/libfoo.so'
    #01 pc 0000000000000100  '/apex/com.android.runtime/lib64/bionic/libc.so'
memory map:
    7a000000-7a020000 r-xp 00001000 07:01 12345 '/data/app/base.apk!/lib/arm64-v8a/libfoo.so'
    7b000000-7b040000 r-xp 00000000 07:01 99 '/apex/com.android.runtime/lib64/bionic/libc.so'
"""

def regen():
    os.makedirs(FIX, exist_ok=True)
    E = EVENTS()
    for name, seqs in (("before.bin", range(1, 11)),
                       ("after.bin", range(9, 16)),
                       ("tail.bin", range(13, 18)),
                       ("sigs.bin", range(20, 26))):
        with open(os.path.join(FIX, name), "wb") as f:
            for s in seqs: f.write(E[s])
    # 旧版 64B 事件格式夹具（3 条递增 seq，data=24B）
    with open(os.path.join(FIX, "legacy64.bin"), "wb") as f:
        for s, p in ((1, "/data/adb/frida"), (2, "/proc/self/status"), (3, "libfoo.so")):
            f.write(struct.pack("<QIIIHH", 1000 + s, UID, PID, s, 3, 0)
                    + COMM.encode().ljust(16, b"\0")
                    + p.encode().ljust(24, b"\0"))
    with open(os.path.join(FIX, "maps.txt"), "w") as f: f.write(MAPS_TXT)
    with open(os.path.join(FIX, "tombstone.txt"), "w") as f: f.write(TOMBSTONE_TXT)
    with open(os.path.join(FIX, "v6.bin"), "wb") as f:
        for s in sorted(V6_EVENTS()): f.write(V6_EVENTS()[s])
    with open(os.path.join(FIX, "collapse.bin"), "wb") as f:
        f.write(collapse_events())
    with open(os.path.join(FIX, "README.md"), "w") as f:
        f.write("# Synthetic fixtures\n\n"
                "All .bin files are 128B/event little-endian synthetic records generated by\n"
                "`python3 test_kpmmon.py --regen-fixtures`; no real device data.\n"
                "before.bin=seq 1..10, after.bin=seq 9..15, tail.bin=seq 13..17 (overlap for seq dedupe).\n"
                "sigs.bin=seq 20..25 (signal types 10/11/13/14 + CALLER tags 4/5).\n"
                "legacy64.bin=3 x 64B legacy records. maps.txt / tombstone.txt are synthetic\n"
                "address maps with single-quote separators.\n"
                "v6.bin=16 cntvct-cycle events (LIFECYCLE ts=cntvct, types 41/42/43/44, chain).\n"
                "collapse.bin=4 events with 3 adjacent identical (cross-CPU) records.\n")

def run(*args, env=None):
    r = subprocess.run([sys.executable] + list(args), stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, env=env)
    return r.returncode, r.stdout, r.stderr

def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print("PASS:", msg)

def main():
    if "--regen-fixtures" in sys.argv:
        regen()
        print("regenerated", FIX)
        return 0
    if not os.path.isfile(os.path.join(FIX, "before.bin")):
        regen()
    E = EVENTS()
    B = os.path.join(FIX, "before.bin")
    A = os.path.join(FIX, "after.bin")
    T = os.path.join(FIX, "tail.bin")
    M = os.path.join(FIX, "maps.txt")
    TB = os.path.join(FIX, "tombstone.txt")
    L = os.path.join(FIX, "legacy64.bin")
    SIGS = os.path.join(FIX, "sigs.bin")

    # 0) 夹具结构校验
    for name in ("before.bin", "after.bin", "tail.bin", "sigs.bin"):
        raw = open(os.path.join(FIX, name), "rb").read()
        check(len(raw) % 128 == 0, f"{name} 是 128B 整数倍 ({len(raw)//128} 条)")

    # 1) 旧式位置参数向后兼容
    for mode in ("sig", "path", "all", "trace", "proc", "read"):
        rc, out, err = run(SHOW, B, mode)
        check(rc == 0 and out.strip(), f"旧式调用 events.bin {mode}")
    rc, out, _ = run(SHOW, B, "all", str(UID), "30", "KILL")
    check(rc == 0 and "KILL" in out and "target.app" in out,
          "旧式 all [uid] [count] [target]")
    rc, out, _ = run(SHOW, B, "all")
    check("caller=OPENAT" in out and "caller=FACCESS" in out
          and "OPENAT(1) ret=-2 path='/proc/self/maps'" in out,
          "CALLER tag 扩展(1/3) 与 PATH_RET orig_type=1")

    # 2) 多文件 seq 合并与去重
    rc, out, _ = run(SHOW, B, A, "all", "--jsonl")
    objs = [json.loads(x) for x in out.splitlines()]
    seqs = [o["seq"] for o in objs]
    check(rc == 0 and seqs == list(range(1, 16)),
          "多文件合并: seq 1..15 升序且重叠段(9..10)去重")
    rc, out, _ = run(SHOW, B, A, T, "all", "--jsonl")
    seqs3 = [json.loads(x)["seq"] for x in out.splitlines()]
    check(rc == 0 and seqs3 == list(range(1, 18)),
          "三文件合并: seq 1..17 升序去重")
    rc, out, _ = run(SHOW, L, "path", "--jsonl")
    check(rc == 0 and len(out.splitlines()) == 3, "64B 旧格式自动识别仍可用")

    # 3) --maps pc/lr 转换（maps 与 tombstone 单引号分隔符）
    for maps in (M, TB):
        rc, out, _ = run(SHOW, B, "all", "--maps", maps)
        check(rc == 0 and "pc=0x7a001234(libfoo.so+0x2234)" in out
              and "lr=0x7b000100(libc.so+0x100)" in out
              and out.count("(libfoo.so+0x2234)") >= 3,
              f"--maps {os.path.basename(maps)}: CALLER/KILL pc/lr → lib.so+0xoff")
    rc, out, _ = run(SHOW, SIGS, "all", "--maps", M)
    check(rc == 0 and out.count("(libfoo.so+0x2234)") == 5
          and out.count("(libfoo.so+0x3345)") == 1
          and "caller=READLINK" in out and "caller=FSTAT" in out
          and all(t in out for t in ("TGKILL", "TKILL", "SIGQUEUE", "TGSIGQUEUE")),
          "--maps 覆盖信号 10/11/13/14 与 CALLER tag 4/5")
    rc, out, _ = run(SHOW, B, A, "--jsonl")
    check(rc == 0 and len(out.splitlines()) == 15,
          "多文件无 mode 时默认 all（而非 sig）")

    # 4) --summary
    rc, out, _ = run(SHOW, B, "--summary", "--maps", M)
    check(rc == 0 and "per-type counts" in out and "needle FACCESS/OPENAT/PATH_RET HIT-vs-ENOENT" in out
          and "needle_HIT=1 needle_ENOENT=1" in out and "signal / exit list" in out
          and "libfoo.so+0x2234" in out, "--summary 统计与信号清单")

    # 5) --summary-diff
    rc, out, _ = run(SHOW, A, "--summary-diff", B, "--maps", M)
    check(rc == 0 and "--- added detection items" in out
          and "+ FACCESS path=/system/lib64/libmagisk.so" in out
          and "+ PATH_RET orig=FACCESS HIT path=/data/adb/modules" in out
          and "--- removed detection items" in out
          and "- FACCESS path=/system/lib64/libfrida.so" in out
          and "- PATH_RET orig=OPENAT ENOENT path=/proc/self/maps" in out
          and "KILL disappeared: YES" in out,
          "--summary-diff 新增/消失检测项 + KILL 消失")
    rc, out, _ = run(SHOW, B, "--summary-diff", A, "--maps", M)
    check(rc == 0 and "KILL disappeared: N/A (no KILL in before)" in out
          and "+ FACCESS path=/system/lib64/libfrida.so" in out,
          "反向 diff: 检测项方向反转且 KILL 基线为 0")

    # 6) --jsonl（含 pc_sym）
    rc, out, _ = run(SHOW, A, "all", "--maps", M, "--jsonl")
    js = [json.loads(x) for x in out.splitlines()]
    check(rc == 0 and len(js) == 7
          and any(o.get("pc_sym") == "libfoo.so+0x3345" for o in js)
          and any(o.get("type") == "SIGACTION" and "HANDLER-INSTALLED" in o["val"] for o in js),
          "--jsonl 结构化输出 + pc_sym/HANDLER-INSTALLED")
    rc, out, _ = run(SHOW, B, "all", "--jsonl")
    check(rc == 0 and any(json.loads(x).get("orig_type") == 1 for x in out.splitlines()),
          "--jsonl PATH_RET orig_type=1 (failed openat)")

    # 7) --handoff
    rc, out, _ = run(SHOW, B, A, "all", "--maps", M, "--handoff")
    lines = out.splitlines()
    check(rc == 0 and "stackplz --brk libfoo.so+0x2234" in lines
          and "ktrace trace 3001 libfoo.so --entry-va 0x2234 --once" in lines
          and "stackplz --brk libfoo.so+0x3345" in lines,
          "--handoff 生成 stackplz/ktrace 命令")

    # 8) host CLI 委托（不接触设备）
    rc, out, _ = run(HOST, "--help")
    check(rc == 0 and all(c in out for c in ("arm", "status", "dump", "decode", "diff")),
          "kpmmon.py 子命令齐全")
    rc, out, _ = run(HOST, "arm", "not_a_uid")
    check(rc == 2, "arm 拒绝非数字 uid（无需 adb）")
    rc, out, _ = run(HOST, "decode", B, "all", "--maps", M, "--jsonl")
    check(rc == 0 and len(out.splitlines()) == 10, "kpmmon.py decode 透传")
    rc, out, _ = run(HOST, "diff", B, A, "--maps", M)
    check(rc == 0 and "KILL disappeared: YES" in out, "kpmmon.py diff 委托")

    # 9) kpmmon.py 的 adb shell 命令构造（假 adb stub，绝不接触真实设备）
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "adb.log")
        stub = os.path.join(td, "fake_adb")
        with open(stub, "w") as f:
            f.write("#!/usr/bin/env python3\n"
                    "import sys, os\n"
                    "with open(os.environ['FAKE_ADB_LOG'], 'a') as g:\n"
                    "    g.write('|'.join(sys.argv[1:]) + '\\n')\n"
                    "remote = sys.argv[-1] if len(sys.argv) > 2 else ''\n"
                    "if remote.startswith('touch ') and 'cat ' in remote:\n"
                    "    sys.stdout.buffer.write(open(os.environ['FAKE_ADB_DUMP'], 'rb').read())\n"
                    "else:\n"
                    "    sys.stdout.write('[KPMMON] status seq=10 drops=0\\n')\n")
        os.chmod(stub, 0o755)
        env = dict(os.environ, FAKE_ADB_LOG=log, FAKE_ADB_DUMP=B)
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "arm", str(UID), env=env)
        check(rc == 0, "kpmmon.py arm 成功调用 clear + uid=")
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "status", env=env)
        check(rc == 0 and "[KPMMON] status" in out, "kpmmon.py status 读 dmesg")
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial",
                         "dump", "-o", td, env=env)
        dumps = [x for x in os.listdir(td) if x.endswith(".bin")]
        check(rc == 0 and len(dumps) == 1
              and open(os.path.join(td, dumps[0]), "rb").read() == open(B, "rb").read(),
              "kpmmon.py dump 生成时间戳 .bin 且字节一致")
        cmds = open(log).read()
        check("-s|fakeserial" in cmds and "ctl0 kpm-monitor clear" in cmds
              and f"ctl0 kpm-monitor uid={UID}" in cmds
              and "dmesg | grep -F '[KPMMON]'" in cmds
              and "touch /data/local/tmp/.kpmmondump; cat /data/local/tmp/.kpmmondump" in cmds,
              "arm/status/dump 的 adb shell 命令符合规格")

    # 10) v6.0.0 新事件解码（128B 合成夹具）
    V6 = os.path.join(FIX, "v6.bin")
    CL = os.path.join(FIX, "collapse.bin")
    for name in ("v6.bin", "collapse.bin"):
        raw = open(os.path.join(FIX, name), "rb").read()
        check(len(raw) % 128 == 0, f"{name} 是 128B 整数倍 ({len(raw)//128} 条)")
    rc, out, _ = run(SHOW, V6, "all")
    check(rc == 0
          and "stack=FACCESS(3) pid=4101 pc=0x7a001234 lr=0x7b000100 mode=fp count=3 frames=[0x7a002345,0x7b000200,0x7a003000]" in out
          and "child=4101 parent=4100 flags=0x1200000 (CLONE_PROC)" in out
          and "child=4102 parent=4101 flags=0x10000 (CLONE_THREAD)" in out
          and "addr=0x7a000000 len=8192(0x2000)" in out
          and "pidfd=7 sig=9(KILL) flags=0x0" in out,
          "type 41 STACK / 42 CLONE_RET / 43 MINCORE / 44 PIDFD_SIGNAL 解码")
    rc, out, _ = run(SHOW, V6, "all", "--maps", M)
    check(rc == 0 and "pc=0x7a001234(libfoo.so+0x2234)" in out
          and "stack=FACCESS(3)" in out, "STACK(41) pc/lr 支持 --maps 符号化")

    # 11) --cntfrq / --t0（LIFECYCLE ts=cntvct 自动识别 + jiffies 兼容）
    rc, out, _ = run(SHOW, V6, "all", "--cntfrq", str(V6_FRQ), "--jsonl")
    objs = [json.loads(x) for x in out.splitlines()]
    check(rc == 0 and len(objs) == 16 and objs[0]["ts_unit"] == "cntvct"
          and objs[0]["cntfrq"] == V6_FRQ and objs[0]["ts_ns"] == 5_000_000
          and objs[0]["ts_msec"] == 5.0,
          "--cntfrq 自动识别 LIFECYCLE ts=cntvct 并换算 ns/msec")
    want_wall = datetime.datetime.fromtimestamp(V6_T0 + 0.005,
                                                datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    rc, out, _ = run(SHOW, V6, "all", "--cntfrq", str(V6_FRQ), "--t0", str(int(V6_T0)))
    check(rc == 0 and want_wall in out and "5000000ns(5.000ms)" in out,
          "--t0 EPOCH 对齐墙钟时间")
    iso = datetime.datetime.fromtimestamp(V6_T0, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rc, out, _ = run(SHOW, V6, "all", "--cntfrq", str(V6_FRQ), "--t0", iso, "--jsonl")
    check(rc == 0 and json.loads(out.splitlines()[0])["ts_wall"] == want_wall,
          "--t0 支持 ISO8601 基准")
    rc, out, _ = run(SHOW, B, "all", "--cntfrq", str(V6_FRQ),
                     "--t0", str(int(V6_T0)), "--jsonl")
    o0 = json.loads(out.splitlines()[0])
    check(rc == 0 and o0["ts_unit"] == "jiffies" and o0["ts_ns"] == 1001 * 10_000_000,
          "旧版 jiffies dump 不被 --cntfrq 误换算")

    # 12) --collapse-cross-cpu（默认关闭）
    rc, out, _ = run(SHOW, CL, "all", "--jsonl")
    check(rc == 0 and len(out.splitlines()) == 4, "默认不折叠相邻同键事件")
    rc, out, _ = run(SHOW, CL, "all", "--collapse-cross-cpu", "--jsonl")
    objs = [json.loads(x) for x in out.splitlines()]
    check(rc == 0 and len(objs) == 2 and objs[0]["n"] == 3 and objs[0]["collapse"] == 3,
          "--collapse-cross-cpu 聚合 n/collapse 计数")
    rc, out, _ = run(SHOW, CL, "all", "--collapse-cross-cpu")
    check(rc == 0 and len(out.splitlines()) == 2
          and "x3 " in out and "[cross-cpu x3]" in out,
          "--collapse-cross-cpu 合并为一条 xN 行")

    # 13) --report 与 --fingerprint-out
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "fingerprint.json")
        rc, out, _ = run(SHOW, V6, "--report", "--fingerprint-out", fp,
                         "--maps", M, "--cntfrq", str(V6_FRQ))
        check(rc == 0 and "p4101#g1" in out and "p4102#g1" in out
              and "child=4101 parent=4100" in out
              and "[NEEDLE]" in out and "[PATH_RET HIT]" in out and "[PATH_RET ENOENT]" in out
              and "[CALLER]" in out and "[STACK]" in out
              and "[KILL_SITE]" in out and "[EXIT_GROUP]" in out
              and "*** FULL CHAIN ***" in out,
              "--report 代际分组与 needle->PATH_RET->CALLER/STACK->KILL_SITE->EXIT_GROUP 链")
        data = json.load(open(fp))
        check({"needle_paths", "hit_miss_counts", "pc_clusters"} <= set(data)
              and data["hit_miss_counts"]["path_ret_hit"] >= 1
              and data["hit_miss_counts"]["path_ret_enoent"] >= 1
              and "/system/lib64/libfrida.so" in data["needle_paths"]
              and "/proc/self/maps" in data["needle_paths"]
              and data["pc_clusters"]
              and any("libfoo.so" in c["cluster"] for c in data["pc_clusters"]),
              "--fingerprint-out 导出 needle 路径、命中计数与 pc 簇")

    # 14) kpmmon.py v6 子命令与 --meta（假 adb stub，不接触真实设备）
    rc, out, _ = run(HOST, "--help")
    check(rc == 0 and all(c in out for c in ("peek", "mark", "stage", "selftest", "freeze", "--meta")),
          "kpmmon.py --help 列出 v6 子命令与 --meta")
    src = open(HOST).read()
    check("192.168." not in src and str(UID) not in src and str(V6_UID) not in src
          and ".kpmmonpeek" in src,
          "kpmmon.py 无硬编码设备 IP/uid，含 .kpmmonpeek 通道")
    STATUS_V6 = ("[KPMMON] v6.0.0 init uid=20001 pid=4100 cntfrq=24000000 stage=0x7\n"
                 "[KPMMON] status seq=16 head=16 drops=0 target=uid comm=1 cpus=8 per_cpu=1024"
                 " cntfrq=24000000 gen=1 stage=0x7 freeze_on_kill=1 frozen=0 stop=none\n")
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "adb.log")
        stub = os.path.join(td, "fake_adb")
        with open(stub, "w") as f:
            f.write("#!/usr/bin/env python3\n"
                    "import sys, os\n"
                    "with open(os.environ['FAKE_ADB_LOG'], 'a') as g:\n"
                    "    g.write('|'.join(sys.argv[1:]) + '\\n')\n"
                    "remote = sys.argv[-1] if len(sys.argv) > 2 else ''\n"
                    "if remote.startswith('touch ') and 'cat ' in remote:\n"
                    "    sys.stdout.buffer.write(open(os.environ['FAKE_ADB_DUMP'], 'rb').read())\n"
                    "elif remote.startswith('dmesg | grep'):\n"
                    "    sys.stdout.write(os.environ.get('FAKE_ADB_STATUS', ''))\n"
                    "else:\n"
                    "    sys.stdout.write('[KPMMON] status seq=10 drops=0\\n')\n")
        os.chmod(stub, 0o755)
        env = dict(os.environ, FAKE_ADB_LOG=log, FAKE_ADB_DUMP=V6, FAKE_ADB_STATUS=STATUS_V6)
        for args, needle in ((["mark", "probeA"], "ctl0 kpm-monitor mark=probeA"),
                             (["stage", "0x7"], "ctl0 kpm-monitor stage=0x7"),
                             (["selftest"], "ctl0 kpm-monitor selftest"),
                             (["freeze", "1"], "ctl0 kpm-monitor freeze_on_kill=1"),
                             (["freeze", "0"], "ctl0 kpm-monitor freeze_on_kill=0"),
                             (["compat", "1"], "ctl0 kpm-monitor compat=1"),
                             (["extra", "0"], "ctl0 kpm-monitor extra=0")):
            open(log, "w").close()
            rc, _, _ = run(HOST, "--adb", stub, "-s", "fakeserial", *args, env=env)
            check(rc == 0 and needle in open(log).read(),
                  f"kpmmon.py {' '.join(args)} 发送 {needle}")
        open(log, "w").close()
        rc, _, _ = run(HOST, "stage", "bogus", env=env)
        check(rc == 2, "stage 拒绝非法掩码")
        rc, _, _ = run(HOST, "freeze", "2", env=env)
        check(rc == 2, "freeze 仅接受 0|1")
        open(log, "w").close()
        rc, _, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "arm", str(V6_UID),
                       "--mark", "probeA", "--launch", "echo launched", env=env)
        lines = [l for l in open(log).read().splitlines()
                 if not l.endswith("|shell|id -u") and not l.endswith("|shell|su -c id -u")]
        check(rc == 0 and len(lines) == 4
              and "ctl0 kpm-monitor clear" in lines[0]
              and f"ctl0 kpm-monitor uid={V6_UID}" in lines[1]
              and "ctl0 kpm-monitor mark=probeA" in lines[2]
              and lines[3] == "-s|fakeserial|shell|echo launched"
              and all(l.startswith("-s|fakeserial|shell|") for l in lines),
              "arm --mark --launch 顺序为 clear->uid->mark->shell_cmd 且 serial 始终传入")
        open(log, "w").close()
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "peek",
                         "-o", td, "--prefix", "peek", env=env)
        peeks = [x for x in os.listdir(td) if x.startswith("peek_") and x.endswith(".bin")]
        check(rc == 0 and len(peeks) == 1
              and open(os.path.join(td, peeks[0]), "rb").read() == open(V6, "rb").read()
              and "-s|fakeserial|shell|touch /data/local/tmp/.kpmmonpeek; cat /data/local/tmp/.kpmmonpeek" in open(log).read(),
              "peek 只读快照 .kpmmonpeek（非破坏性 drain）")
        wdir = os.path.join(td, "watchout")
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "watch", "--max", "1",
                         "--interval", "0", "-o", wdir, env=env)
        check(rc == 0 and any(f.startswith("watch_") and f.endswith(".bin")
                              for f in os.listdir(wdir)) if os.path.isdir(wdir) else False,
              "watch 连续 dump 生成文件并解码")
        open(log, "w").close()
        rc, out, _ = run(HOST, "--adb", stub, "-s", "fakeserial", "dump",
                         "-o", td, "--prefix", "meta", "--meta", "--maps", M, env=env)
        mp = os.path.join(td, "meta.json")
        meta = json.load(open(mp))
        check(rc == 0 and os.path.isfile(mp) and meta["kpm_version"] == "6.0.0"
              and meta["cntfrq"] == V6_FRQ and meta["ts_unit"] == "cntvct"
              and meta["ctl0_params"].get("stage") == "0x7"
              and meta["ctl0_params"].get("freeze_on_kill") == "1"
              and meta["maps_path"] == M and "libfoo.so" in meta["maps_text"]
              and "dmesg | grep -F '[KPMMON]'" in open(log).read(),
              "dump --meta 写 kpm 版本/cntfrq/ctl0 参数/可选 maps 到 meta.json")
        rc, out, _ = run(SHOW, V6, "--meta-in", mp, "--jsonl")
        objs = [json.loads(x) for x in out.splitlines()]
        check(rc == 0 and objs[0]["cntfrq"] == V6_FRQ
              and any(o.get("pc_sym") == "libfoo.so+0x2234" for o in objs),
              "--meta-in 使归档 dump 可按 cntfrq/maps 重解码")

    print("\nALL SELF-TESTS PASSED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
