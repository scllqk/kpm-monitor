#!/usr/bin/env python3
"""kpm-monitor host-side CLI（纯 stdlib，仅通过 'adb shell' 驱动，无设备端守护/客户端二进制）

子命令:
  arm <uid>                   clear + uid=<uid> 布防（uid 由参数传入，不硬编码）
  status                      读取 dmesg 中 [KPMMON] 状态行
  dump                        增量排空内核 ring 到带时间戳的本地 .bin
  decode <args...>            透传给同目录 kpmmon_show.py
  diff <before> <after>       比较两个 dump 的检测项与 KILL 是否消失

设备通过 -s/--serial 指定（可为 IP:port，但从不硬编码）。kpatch 路径由 --kpatch 指定。
"""
import argparse, os, sys, shlex, subprocess, datetime, time

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
SHOW_PY = os.path.join(TOOLS_DIR, "kpmmon_show.py")
DEFAULT_KPATCH = "/data/adb/modules/KPatch-Next/bin/kpatch"
DUMP_PATH = "/data/local/tmp/.kpmmondump"

def adb_cmd(args, serial=None, adb="adb"):
    return [adb] + (["-s", serial] if serial else []) + args

def run_remote(remote, serial=None, adb="adb", binary=False):
    cmd = adb_cmd(["shell", remote], serial, adb)
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

def show_result(r, label=None):
    if label: print(label)
    if r.stdout:
        data = r.stdout if isinstance(r.stdout, bytes) else r.stdout.encode()
        sys.stdout.buffer.write(data)
        if not data.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")
    if r.stderr:
        data = r.stderr if isinstance(r.stderr, bytes) else r.stderr.encode()
        sys.stderr.buffer.write(data)
    return r.returncode

def ctl(kpatch, arg):
    return f"{shlex.quote(kpatch)} kpm ctl0 kpm-monitor {arg}"

def cmd_arm(a):
    uid = str(a.uid)
    if not uid.isdigit():
        print("uid 必须为数字", file=sys.stderr); return 2
    rc = 0
    for arg in ("clear", f"uid={uid}"):
        r = run_remote(ctl(a.kpatch, arg), a.serial, a.adb)
        rc = show_result(r, f"$ adb shell {ctl(a.kpatch, arg)}") or rc
    return rc

def cmd_status(a):
    if a.trigger:
        r = run_remote(ctl(a.kpatch, "status"), a.serial, a.adb)
        if r.returncode: return show_result(r)
    remote = f"dmesg | grep {shlex.quote('[KPMMON]')} | tail -n {a.lines}"
    r = run_remote(remote, a.serial, a.adb)
    return show_result(r)

def cmd_dump(a):
    os.makedirs(a.output_dir, exist_ok=True)
    remote = f"touch {shlex.quote(a.dump_path)}; cat {shlex.quote(a.dump_path)}"
    written = []
    for i in range(a.repeat):
        r = run_remote(remote, a.serial, a.adb, binary=True)
        if r.returncode:
            sys.stderr.buffer.write(r.stderr or b"")
            return r.returncode
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        name = f"{a.prefix}_{stamp}.bin"
        path = os.path.join(a.output_dir, name)
        with open(path, "wb") as f:
            f.write(r.stdout)
        written.append(path)
        print(f"{path}  {len(r.stdout)} bytes  ({len(r.stdout) // 128} x128B)")
        if i + 1 < a.repeat and a.interval > 0:
            time.sleep(a.interval)
    return 0

def cmd_diff(a):
    cmd = [sys.executable, SHOW_PY, a.after, "--summary-diff", a.before]
    if a.maps: cmd += ["--maps", a.maps]
    return subprocess.call(cmd)

def build_parser():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--adb", default="adb")
    p.add_argument("-s", "--serial", default=None, help="adb -s <serial>（可为 IP:port，不硬编码）")
    p.add_argument("--kpatch", default=DEFAULT_KPATCH, help="设备端 kpatch 路径")
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("arm", help="clear + uid=<uid>")
    pa.add_argument("uid", help="目标 uid（必传）")
    pa.set_defaults(func=cmd_arm)

    ps = sub.add_parser("status", help="读取 dmesg [KPMMON] 状态行")
    ps.add_argument("-n", "--lines", type=int, default=40)
    ps.add_argument("--trigger", action="store_true", help="先调用 ctl0 status 触发新状态行")
    ps.set_defaults(func=cmd_status)

    pd = sub.add_parser("dump", help="增量排空内核 ring 到时间戳 .bin")
    pd.add_argument("-o", "--output-dir", default=".")
    pd.add_argument("--prefix", default="kpmmon")
    pd.add_argument("--dump-path", default=DUMP_PATH)
    pd.add_argument("--repeat", type=int, default=1)
    pd.add_argument("--interval", type=float, default=1.0)
    pd.set_defaults(func=cmd_dump)

    pdif = sub.add_parser("diff", help="比较两个 dump（before -> after）")
    pdif.add_argument("before")
    pdif.add_argument("after")
    pdif.add_argument("--maps")
    pdif.set_defaults(func=cmd_diff)
    return p

def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    # decode 参数原样透传（含 --maps/--jsonl/--summary 等），不经过 argparse 解析
    if argv and argv[0] == "decode":
        return subprocess.call([sys.executable, SHOW_PY] + argv[1:])
    a = build_parser().parse_args(argv)
    return a.func(a)

if __name__ == "__main__":
    sys.exit(main())
