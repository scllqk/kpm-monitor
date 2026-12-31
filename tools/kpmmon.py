#!/usr/bin/env python3
"""kpm-monitor host-side CLI（纯 stdlib，仅通过 'adb shell' 驱动，无设备端守护/客户端二进制）

子命令:
  arm <uid> [--mark TAG] [--launch SHELL_CMD]
                              clear + uid=<uid> + 可选 mark + 可选 shell_cmd 布防
  status                      读取 dmesg 中 [KPMMON] 状态行
  dump [--meta] [--maps FILE] [--cntfrq HZ]
                              增量排空内核 ring 到带时间戳的本地 .bin，
                              --meta 在 .bin 旁写 meta.json（F11 可重解码归档）
  peek                        只读快照 .kpmmonpeek（非破坏性，uid 0/1000/2000）
  mark TAG                    ctl0 mark=TAG 打 lifecycle 标记
  stage MASK                  ctl0 stage=MASK 动态 hook 分级
  selftest                    ctl0 selftest
  watch [--interval S] [--mode all] [--max N] [--filter REGEX]
                              持续增量排空 ring + 实时解码 + seq 断档/drop 告警（Ctrl-C 停止）
  freeze 0|1                  ctl0 freeze_on_kill=0|1
  full 0|1                    ctl0 full=0|1 全量内容流开关（事件 55 READ_FULL）
  fullpath SUB                只采路径含 SUB 的 fd（空串清除过滤）
  fullpid PID                只采该 pid（0=全部）
  fullcap BYTES              每 fd 字节上限（1024..4194304，0=默认 256KB）
  compat 0|1                  ctl0 compat=0|1 32 位 compat 钩子事件开关
  extra 0|1                   ctl0 extra=0|1 解钩/重挂 EXTRA 类 syscall 钩子（降开销）
  su 自动检测: adb shell 非 root 时自动用 su -c（--no-su 关闭）
  decode <args...>            透传给同目录 kpmmon_show.py
  diff <before> <after>       比较两个 dump 的检测项与 KILL 是否消失

设备通过 -s/--serial 指定（可为 IP:port，但从不硬编码）；uid 总由参数传入。
kpatch 路径由 --kpatch 指定。
"""
import argparse, os, sys, shlex, subprocess, datetime, time, json, re, struct

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
SHOW_PY = os.path.join(TOOLS_DIR, "kpmmon_show.py")
DEFAULT_KPATCH = "/data/adb/modules/KPatch-Next/bin/kpatch"
DUMP_PATH = "/data/local/tmp/.kpmmondump"
PEEK_PATH = "/data/local/tmp/.kpmmonpeek"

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

def priv(a, cmd):
    """adb shell 非 root 时（uid 2000），特权命令走 su -c。"""
    return f"su -c {shlex.quote(cmd)}" if getattr(a, "su", False) else cmd

def ctl(kpatch, arg, su=False):
    c = f"{shlex.quote(kpatch)} kpm ctl0 kpm-monitor {shlex.quote(str(arg))}"
    return f"su -c {shlex.quote(c)}" if su else c

def status_text(a):
    """触发一次 ctl0 status 并读取 dmesg 中最新 [KPMMON] 行（仅 --meta 时调用）。"""
    run_remote(ctl(a.kpatch, "status", getattr(a, "su", False)), a.serial, a.adb)
    remote = priv(a, f"dmesg | grep -F {shlex.quote('[KPMMON]')} | tail -n 200; "
                     f"dmesg | grep -F 'kpm-monitor v' | tail -n 1")
    r = run_remote(remote, a.serial, a.adb)
    return r.stdout.decode(errors="replace").splitlines() if r.returncode == 0 else []

KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(-?(?:0x[0-9a-fA-F]+|\d+|[^\s]+))")
VER_RE = re.compile(r"\bv(\d+\.\d+\.\d+)\b")

def parse_status_meta(lines):
    version, cntfrq, params = None, None, {}
    for ln in reversed(lines):   # 取最近一次加载的版本（dmesg 可能含旧版本行）
        if version is None:
            m = VER_RE.search(ln)
            if m: version = m.group(1)
        kv = dict(KV_RE.findall(ln))
        if cntfrq is None and kv.get("cntfrq", "").isdigit():
            cntfrq = int(kv["cntfrq"])
        if "[KPMMON] status" in ln:
            params = kv
    if params and cntfrq is None and params.get("cntfrq", "").isdigit():
        cntfrq = int(params["cntfrq"])
    return version, cntfrq, params

def write_meta(a, bin_path, bin_bytes):
    lines = status_text(a)
    version, cntfrq, params = parse_status_meta(lines)
    if a.cntfrq is not None:
        cntfrq = a.cntfrq
    v = None
    if version:
        v = tuple(int(x) for x in version.split("."))
    unit = "cntvct" if (v and v >= (6, 0, 0)) else ("jiffies" if version else "unknown")
    meta = {
        "schema": "kpmmon-meta-v1",
        "created": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "bin": os.path.basename(bin_path),
        "bin_bytes": len(bin_bytes),
        "bin_events": len(bin_bytes) // 128,
        "kpm_version": version,
        "ts_unit": unit,
        "cntfrq": cntfrq,
        "ctl0_params": params,
        "status_lines": lines[-10:],
        "maps_path": a.maps,
        "t0_epoch": a.t0,
    }
    if a.maps and os.path.isfile(a.maps):
        with open(a.maps, "r", errors="replace") as f:
            meta["maps_text"] = f.read()
    meta_name = "meta.json" if a.repeat == 1 else (os.path.splitext(os.path.basename(bin_path))[0] + ".meta.json")
    meta_path = os.path.join(os.path.dirname(bin_path), meta_name)
    with open(meta_path, "w") as f:
        json.dump(meta, f, sort_keys=True, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"{meta_path}  kpm={version or 'unknown'} cntfrq={cntfrq} unit={unit}")
    return meta_path

def cmd_arm(a):
    uid = str(a.uid)
    if not uid.isdigit():
        print("uid 必须为数字", file=sys.stderr); return 2
    args = ["clear", f"uid={uid}"]
    if a.mark:
        args.append(f"mark={a.mark}")
    rc = 0
    for arg in args:
        c = ctl(a.kpatch, arg, getattr(a, "su", False))
        r = run_remote(c, a.serial, a.adb)
        rc = show_result(r, f"$ adb shell {c}") or rc
    if a.launch:
        r = run_remote(a.launch, a.serial, a.adb)
        rc = show_result(r, f"$ adb shell {a.launch}") or rc
    return rc

def cmd_status(a):
    if a.trigger:
        c = ctl(a.kpatch, "status", getattr(a, "su", False))
        r = run_remote(c, a.serial, a.adb)
        if r.returncode: return show_result(r)
    remote = priv(a, f"dmesg | grep -F {shlex.quote('[KPMMON]')} | tail -n {a.lines}")
    r = run_remote(remote, a.serial, a.adb)
    return show_result(r)

def fetch_content_ranges(path_out, a, cap=131072, max_ranges=16):
    """v7.11.0: 解析 dump 里的 CONTENT_RANGE(70) 事件，用 dd 抓取文件范围并
    以合成 FULL_META(67)+READ_FULL(55) 事件（seq 0xf0000000+）附回 dump，
    使 --read 直接看到 sendfile/splice/copy_file_range/mmap 的内容。"""
    try:
        raw = open(path_out, "rb").read()
    except OSError:
        return 0
    if len(raw) < 128 or len(raw) % 128:
        return 0
    ranges = []
    for o in range(0, len(raw), 128):
        ts, uid, pid, seq, rtyp, n = struct.unpack_from("<QIIIHH", raw, o)
        typ = rtyp & 0x7FFF
        if typ != 70:
            continue
        d = raw[o+40:o+128]
        fd, op = struct.unpack_from("<ii", d)
        off, ln = struct.unpack_from("<QQ", d, 8)
        pth = d[24:].rstrip(b"\0").decode(errors="replace")
        comm = raw[o+24:o+40]
        if not pth.startswith("/") or ln <= 0:
            continue
        ranges.append((ts, uid, pid, fd, op, off, ln, pth, comm))
        if len(ranges) >= max_ranges:
            break
    if not ranges:
        return 0
    # 同一 (pid,path) 的连续 offset 范围合并（如 splice 分块循环），一次 dd 取整段
    merged = []
    for r in ranges:
        ts, uid, pid, fd, op, off, ln, pth, comm = r
        if (merged and merged[-1][2] == pid and merged[-1][7] == pth and
                off == merged[-1][5] + merged[-1][6] and merged[-1][6] + ln <= cap):
            m0 = merged[-1]
            merged[-1] = (m0[0], m0[1], m0[2], m0[3], m0[4], m0[5], m0[6] + ln, m0[7], m0[8])
        else:
            merged.append(r)
    ranges = merged[:max_ranges]
    seq_ctr = 0
    fetched = 0
    total = 0
    chunks = []
    for (ts, uid, pid, fd, op, off, ln, pth, comm) in ranges:
        take = min(ln, cap)
        data = b""
        # v7.12.0: 路径失效/权限变化时回退到 /proc/<pid>/fd/<fd>（即使已 unlink，只要 fd 还开着）
        for cand in (pth, f"/proc/{pid}/fd/{fd}"):
            cmd = (f"dd if={shlex.quote(cand)} bs=65536 skip={off} count={take} "
                   f"iflag=skip_bytes,count_bytes status=none 2>/dev/null")
            r = run_remote(priv(a, cmd), a.serial, a.adb, binary=True)
            if r.returncode == 0 and r.stdout:
                data = r.stdout
                break
        if not data:
            continue
        data = data[:take]
        fetched += 1
        total += len(data)
        sid = 0x40000000 | (fetched & 0xFFFF)
        seq0 = 0xF0000000 + (seq_ctr & 0xFFFFF)
        meta = struct.pack("<iI", fd, sid) + pth.encode(errors="replace")[:79].ljust(80, b"\0")
        chunks.append(struct.pack("<QIIIHH16s88s", ts, uid, pid, seq0, 67, 1, comm, meta[:88]))
        seq_ctr += 1
        for coff in range(0, len(data), 64):
            blk = data[coff:coff+64]
            d = (struct.pack("<iiQII", fd, len(blk), off + coff, coff // 64, sid)
                 + blk).ljust(88, b"\0")
            chunks.append(struct.pack("<QIIIHH16s88s", ts, uid, pid,
                                      0xF0000000 + (seq_ctr & 0xFFFFF), 55, 1, comm, d[:88]))
            seq_ctr += 1
    if chunks:
        with open(path_out, "ab") as f:
            f.write(b"".join(chunks))
        print(f"# content fetched: {fetched} range(s), {total} bytes -> {path_out}", flush=True)
    return total

def _snapshot(a, path, label):
    os.makedirs(a.output_dir, exist_ok=True)
    remote = priv(a, f"touch {shlex.quote(path)}; cat {shlex.quote(path)}")
    written = []
    for i in range(a.repeat):
        r = run_remote(remote, a.serial, a.adb, binary=True)
        if r.returncode:
            sys.stderr.buffer.write(r.stderr or b"")
            return r.returncode
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        name = f"{a.prefix}_{stamp}.bin"
        path_out = os.path.join(a.output_dir, name)
        with open(path_out, "wb") as f:
            f.write(r.stdout)
        written.append(path_out)
        print(f"{path_out}  {len(r.stdout)} bytes  ({len(r.stdout) // 128} x128B)")
        if getattr(a, "fetch", True) and r.stdout:
            try:
                fetch_content_ranges(path_out, a)
            except Exception as e:
                print(f"# content fetch skipped: {e}", file=sys.stderr)
        if getattr(a, "meta", False):
            write_meta(a, path_out, r.stdout)
        if i + 1 < a.repeat and a.interval > 0:
            time.sleep(a.interval)
    return 0

def cmd_dump(a):
    return _snapshot(a, a.dump_path, "dump")

def cmd_peek(a):
    return _snapshot(a, a.peek_path, "peek")

def cmd_simple_ctl(a, arg):
    c = ctl(a.kpatch, arg, getattr(a, "su", False))
    r = run_remote(c, a.serial, a.adb)
    return show_result(r, f"$ adb shell {c}")

def cmd_mark(a):
    if not a.tag.strip():
        print("mark TAG 不能为空", file=sys.stderr); return 2
    return cmd_simple_ctl(a, f"mark={a.tag}")

def cmd_stage(a):
    m = a.mask.strip()
    if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|\d+)", m):
        print("stage MASK 须为十进制或 0x 十六进制掩码", file=sys.stderr); return 2
    return cmd_simple_ctl(a, f"stage={m}")

def cmd_selftest(a):
    return cmd_simple_ctl(a, "selftest")

def cmd_freeze(a):
    return cmd_simple_ctl(a, f"freeze_on_kill={a.value}")

def cmd_compat(a):
    return cmd_simple_ctl(a, f"compat={a.value}")

def cmd_extra(a):
    return cmd_simple_ctl(a, f"extra={a.value}")

def _seq_stats(buf):
    """从 128B 事件流里取 seq：返回 (n, min_seq, max_seq, gap)；空块返回 None。"""
    if len(buf) < 128:
        return None
    seqs = set()
    for o in range(0, len(buf) - 127, 128):
        seqs.add(struct.unpack_from("<I", buf, o + 16)[0])
    if not seqs:
        return None
    lo, hi = min(seqs), max(seqs)
    return len(seqs), lo, hi, (hi - lo + 1) - len(seqs)

def cmd_watch(a):
    """持续增量排空 ring（dump 消费式）+ 实时解码 + seq 断档/drop 告警。"""
    os.makedirs(a.output_dir, exist_ok=True)
    remote = priv(a, f"touch {shlex.quote(DUMP_PATH)}; cat {shlex.quote(DUMP_PATH)}")
    rx = re.compile(a.filter) if a.filter else None
    i = 0
    tot_ev = tot_gap = 0
    try:
        while True:
            r = run_remote(remote, a.serial, a.adb, binary=True)
            if r.returncode:
                sys.stderr.buffer.write(r.stderr or b"")
                return r.returncode
            if r.stdout:
                stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                path_out = os.path.join(a.output_dir, f"{a.prefix}_{stamp}.bin")
                with open(path_out, "wb") as f:
                    f.write(r.stdout)
                st = _seq_stats(r.stdout)
                gap = st[3] if st else 0
                tot_ev += st[0] if st else 0
                tot_gap += gap
                hdr = f"# {path_out}  {len(r.stdout)} bytes"
                if st:
                    hdr += f"  seq={st[1]}..{st[2]} n={st[0]}"
                print(hdr, flush=True)
                if getattr(a, "fetch", True):
                    try:
                        fetch_content_ranges(path_out, a)
                    except Exception:
                        pass
                out = subprocess.run([sys.executable, SHOW_PY, path_out, a.mode],
                                     capture_output=True, text=True).stdout
                for ln in out.splitlines():
                    if rx is None or rx.search(ln):
                        print(ln)
                if gap:
                    print(f"[watch] !! seq gap={gap} (ring drops / unread slots?) "
                          f"cumulative n={tot_ev} gap={tot_gap}", flush=True)
                sys.stdout.flush()
            i += 1
            if a.max and i >= a.max:
                break
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print(f"watch stopped: events={tot_ev} seq_gap={tot_gap}")
    return 0

def cmd_full(a):
    return cmd_simple_ctl(a, f"full={a.value}")

def cmd_fullpath(a):
    return cmd_simple_ctl(a, f"fullpath={a.value}")

def cmd_fullpid(a):
    return cmd_simple_ctl(a, f"fullpid={a.value}")

def cmd_fullcap(a):
    return cmd_simple_ctl(a, f"fullcap={a.value}")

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
    p.add_argument("--su", action="store_true", help="adb shell 非 root 时以 su -c 执行特权命令")
    p.add_argument("--no-su", action="store_true", help="禁用 --su 自动检测（不切 su）")
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("arm", help="clear + uid=<uid> [+ mark] [+ shell_cmd]")
    pa.add_argument("uid", help="目标 uid（必传）")
    pa.add_argument("--mark", default=None, help="可选 lifecycle 标记 mark=TAG")
    pa.add_argument("--launch", default=None, help="可选布防后执行的 shell 命令")
    pa.set_defaults(func=cmd_arm)

    ps = sub.add_parser("status", help="读取 dmesg [KPMMON] 状态行")
    ps.add_argument("-n", "--lines", type=int, default=40)
    ps.add_argument("--trigger", action="store_true", help="先调用 ctl0 status 触发新状态行")
    ps.set_defaults(func=cmd_status)

    def snapshot_opts(sp, path_default, prefix_default):
        sp.add_argument("-o", "--output-dir", default=".")
        sp.add_argument("--prefix", default=prefix_default)
        sp.add_argument("--repeat", type=int, default=1)
        sp.add_argument("--interval", type=float, default=1.0)
        sp.add_argument("--meta", action="store_true", help="在 .bin 旁写 meta.json（F11 可重解码归档）")
        sp.add_argument("--maps", default=None, help="可选 /proc/<pid>/maps 或 tombstone 路径写入 meta")
        sp.add_argument("--cntfrq", type=int, default=None, help="可选 cntfrq Hz 覆盖 meta 中的解析值")
        sp.add_argument("--t0", default=None, help="可选相对时间基准（Unix 秒/ISO8601）写入 meta")
        sp.add_argument("--no-fetch", dest="fetch", action="store_false",
                        help="不抓取 CONTENT_RANGE（sendfile/splice/copy_file_range/mmap）内容")
        return sp

    pd = snapshot_opts(sub.add_parser("dump", help="增量排空内核 ring 到时间戳 .bin"),
                       DUMP_PATH, "kpmmon")
    pd.add_argument("--dump-path", default=DUMP_PATH)
    pd.set_defaults(func=cmd_dump)

    pp = snapshot_opts(sub.add_parser("peek", help="只读快照 .kpmmonpeek（非破坏性）"),
                       PEEK_PATH, "kpmmon_peek")
    pp.add_argument("--peek-path", default=PEEK_PATH)
    pp.set_defaults(func=cmd_peek)

    pm = sub.add_parser("mark", help="ctl0 mark=TAG")
    pm.add_argument("tag")
    pm.set_defaults(func=cmd_mark)

    pst = sub.add_parser("stage", help="ctl0 stage=MASK")
    pst.add_argument("mask")
    pst.set_defaults(func=cmd_stage)

    psl = sub.add_parser("selftest", help="ctl0 selftest")
    psl.set_defaults(func=cmd_selftest)

    pc = sub.add_parser("compat", help="ctl0 compat=0|1 32 位 compat 钩子事件")
    pc.add_argument("value", choices=("0", "1"))
    pc.set_defaults(func=cmd_compat)

    pe = sub.add_parser("extra", help="ctl0 extra=0|1 解钩/重挂 EXTRA 类 syscall 钩子")
    pe.add_argument("value", choices=("0", "1"))
    pe.set_defaults(func=cmd_extra)

    pw = sub.add_parser("watch", help="持续增量 dump + 实时解码")
    pw.add_argument("--interval", type=float, default=1.0)
    pw.add_argument("--mode", default="all")
    pw.add_argument("--max", type=int, default=0, help="最多轮询次数（0=无限）")
    pw.add_argument("--prefix", default="watch")
    pw.add_argument("--filter", default="", help="只输出匹配该正则的解码行")
    pw.add_argument("--no-fetch", dest="fetch", action="store_false",
                    help="不抓取 CONTENT_RANGE 内容")
    pw.add_argument("-o", "--output-dir", default=os.path.expanduser("~/Downloads/kpmmon_watch"))
    pw.set_defaults(func=cmd_watch)

    pf = sub.add_parser("freeze", help="ctl0 freeze_on_kill=0|1")
    pf.add_argument("value", choices=("0", "1"))
    pf.set_defaults(func=cmd_freeze)

    pfu = sub.add_parser("full", help="ctl0 full=0|1 全量内容流")
    pfu.add_argument("value", choices=("0", "1"))
    pfu.set_defaults(func=cmd_full)

    pfp = sub.add_parser("fullpath", help="ctl0 fullpath=SUB 路径子串过滤")
    pfp.add_argument("value")
    pfp.set_defaults(func=cmd_fullpath)

    pfpid = sub.add_parser("fullpid", help="ctl0 fullpid=PID 只采该 pid")
    pfpid.add_argument("value")
    pfpid.set_defaults(func=cmd_fullpid)

    pfc = sub.add_parser("fullcap", help="ctl0 fullcap=BYTES 每 fd 上限")
    pfc.add_argument("value")
    pfc.set_defaults(func=cmd_fullcap)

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
    # v7.0.7: adb shell 非 root 时自动启用 su -c（--no-su 关闭），避免 dump 静默 0 字节
    if hasattr(a, "su") and not a.su and not getattr(a, "no_su", False):
        try:
            r = run_remote("id -u", a.serial, a.adb)
            if r.returncode == 0 and r.stdout.strip() != b"0":
                r2 = run_remote("su -c id -u", a.serial, a.adb)
                if r2.returncode == 0 and r2.stdout.strip() == b"0":
                    a.su = True
        except Exception:
            pass   # 无 adb/无设备时跳过自动检测（测试/离线环境）
    return a.func(a)

if __name__ == "__main__":
    sys.exit(main())
