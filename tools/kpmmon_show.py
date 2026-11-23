#!/usr/bin/env python3
"""kpm-monitor 事件流解码器 (64B v4.4.x / 128B v4.5.x 自动识别)
用法:
  python3 kpmmon_show.py events.bin [sig|path|all|trace] [uid] [trace_count]
  sig   - 信号/退出类（谁杀的，别加 uid）
  path  - 路径/文件类（App 在扫什么）
  all   - 全部事件
  trace - 崩溃面包屑：目标事件前 N 个节点（N 默认为 30，第4参数可调）
          第5参数可指定目标，不填=退出/信号类；可填：
          类型名 CLOSE/CONNECT/KILL/SOCKET/EXIT_GROUP ...（大小写不敏感）
          路径或内容子串，如 /proc/self/maps、binder、frida
          seq=1234 精确指定某条事件
  uid   - 可选，按 uid 过滤（trace 模式下同样生效）
  --maps <path> - 可选，崩溃时刻的 maps 快照（tombstone 的 "memory map" 段或
          /proc/<pid>/maps），把 KILL_SITE 的运行时 pc 换算成 so 名 + 文件内偏移。
          注意换算依赖该 so 当时的加载基址，必须是同一次崩溃的 maps 才准。
"""
import sys, struct

T = {1:"OPENAT", 2:"READLINK", 3:"FACCESS", 4:"FSTAT", 5:"EXECVE",
     6:"SOCKET", 7:"CLONE", 8:"PTRACE", 9:"KILL", 10:"TGKILL", 11:"TKILL",
     12:"EXIT_GROUP", 13:"SIGQUEUE", 14:"TGSIGQUEUE", 15:"LIFECYCLE",
     16:"READCH", 17:"CLOSE", 18:"EXIT", 19:"CONNECT", 20:"SENDTO",
     21:"GETDENTS", 22:"STATX", 23:"READ", 24:"OPENAT2", 25:"MAPS_SAMPLE",
     26:"KILL_SITE"}
SIG = {6:"ABRT", 9:"KILL", 11:"SEGV", 15:"TERM", 19:"STOP", 7:"BUS", 4:"ILL", 8:"FPE"}
SIGTYPES = {9,10,11,12,13,14,18,26}
PATHTYPES = {1,2,3,4,5,22,24}

# 崩溃时刻的 maps（tombstone 或 /proc/<pid>/maps 快照），用于把 KILL_SITE 的
# 运行时 pc 换算成 so 名 + 文件内偏移。行格式: start-end perms offset dev inode path
MAPS = []
def load_maps(path):
    global MAPS
    if not path: return
    try:
        for line in open(path, errors="replace"):
            p = line.split(None, 5)
            if len(p) < 6 or "-" not in p[0]: continue
            try:
                lo, hi = (int(x, 16) for x in p[0].split("-"))
                off = int(p[2], 16)
            except ValueError:
                continue
            MAPS.append((lo, hi, off, p[5].strip()))
    except OSError as e:
        print(f"警告: 读 maps 失败 {path}: {e}")

def resolve_pc(pc):
    """返回 (so路径, 文件内偏移)；无匹配返回 ('', None)。"""
    for lo, hi, off, name in MAPS:
        if lo <= pc < hi:
            return name, off + (pc - lo)
    return "", None

def decode_value(typ, d):
    if typ in PATHTYPES | {15}:
        return d.rstrip(b"\0").decode(errors="replace")
    if typ == 17:
        fd = struct.unpack_from("<i", d)[0]
        return f"fd={fd} {d[4:].rstrip(bytes([0])).decode(errors='replace')}"
    if typ == 25:  # MAPS_SAMPLE: fd,len,start(u64) + 64B contiguous maps chunk
        fd, ln = struct.unpack_from("<ii", d)
        start = struct.unpack_from("<Q", d, 8)[0]
        raw = d[16:80]
        sample = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
        return f"fd={fd} len={ln} maps_off={start} hex={raw.hex()} ascii={sample}"
    if typ == 26:  # KILL_SITE: pc(u64) | sig(u32) | target_pid(i32) | target_tid(i32)
        pc = struct.unpack_from("<Q", d)[0]
        sig, tp, tt = struct.unpack_from("<Iii", d, 8)
        so, fo = resolve_pc(pc)
        loc = f" so={so} file_off=0x{fo:x}" if fo is not None else ""
        return f"pc=0x{pc:x} sig={sig}({SIG.get(sig,'EXIT' if sig==0 else '?')}) tpid={tp} ttid={tt}{loc}"
    if typ == 23:
        fd, ln = struct.unpack_from("<ii", d)
        return f"fd={fd} len={ln} {d[8:].rstrip(bytes([0])).decode(errors='replace')}"
    if typ == 16:
        return "fd=%d events=%d" % struct.unpack_from("<ii", d)
    if typ in (9,10,11,13,14):
        p,t,s = struct.unpack_from("<iiI", d)
        return f"pid={p} tid={t} sig={s}({SIG.get(s,'?')})"
    if typ in (12,18):
        return "code=%d" % struct.unpack_from("<i", d)[0]
    if typ == 19:
        return "sockaddr=" + d[:16].hex() + " fd=%d" % struct.unpack_from("<i", d, 16)[0]
    if typ in (20,21):
        a,bb = struct.unpack_from("<ii", d)
        return f"fd={a} n={bb}"
    if typ in (6,7,8,24):
        return " ".join(str(x) for x in struct.unpack_from("<III", d))
    return d.rstrip(b"\0").hex()[:80]

def main():
    if len(sys.argv) < 2:
        print(__doc__); return
    argv = sys.argv[1:]
    maps_path = None
    if "--maps" in argv:
        k = argv.index("--maps")
        if k + 1 < len(argv):
            maps_path = argv[k + 1]
        del argv[k:k + 2]
    load_maps(maps_path)
    b = open(argv[0], "rb").read()
    mode = argv[1] if len(argv) > 1 else "sig"
    uidf = int(argv[2]) if len(argv) > 2 and argv[2] else None
    count = int(argv[3]) if len(argv) > 3 and argv[3] else 30
    target = argv[4] if len(argv) > 4 and argv[4] else None
    def seq_ok(stride):
        if len(b) < stride * 3: return False
        s = [struct.unpack_from("<I", b, k * stride + 16)[0] for k in range(3)]
        return s[1] == s[0] + 1 and s[2] == s[1] + 1
    esz = 128 if seq_ok(128) else 64
    if esz == 64:
        print("提示: 旧版 64B 事件格式，新事件类型解码可能不全")

    E = []
    for i in range(len(b) // esz):
        o = i * esz
        ts, uid, pid, seq, typ, n = struct.unpack_from("<QIIIHH", b, o)
        if uidf is not None and uid != uidf: continue
        comm = b[o+24:o+40].rstrip(b"\0").decode(errors="replace")
        val = decode_value(typ, b[o+40:o+esz])
        E.append((ts, uid, pid, seq, typ, n, comm, val))

    def line(e, mark=" "):
        ts, uid, pid, seq, typ, n, comm, val = e
        return f"{mark}{seq:6d} u{uid:<6d} p{pid:<6d} {T.get(typ,typ):11s} x{n:<4d} {comm:16s} {val}"

    if mode == "trace":
        if target and target.lower().startswith("seq="):
            want = int(target[4:])
            crash = [k for k,e in enumerate(E) if e[3] == want]
        elif target:
            q = target.lower()
            crash = [k for k,e in enumerate(E)
                     if q == T.get(e[4],"").lower()
                     or q in e[7].lower() or q in e[6].lower()]
        else:
            crash = [k for k,e in enumerate(E) if e[4] in SIGTYPES]
        if not crash:
            print(f"没有匹配的目标事件: {target or '退出/信号'}，显示最后 {min(count,len(E))} 条：")
            for e in E[-count:]: print(line(e))
            return
        for k in crash:
            c = E[k]
            print("=" * 100)
            print("目标节点:", line(c, ">"))
            print(f"--- 前 {min(count,k)} 个节点（* = 同 pid） ---")
            for e in E[max(0, k-count):k]:
                print(line(e, "*" if e[2] == c[2] else " "))
        return

    for e in E:
        if mode == "sig" and e[4] not in SIGTYPES: continue
        if mode == "path" and e[4] not in PATHTYPES and e[4] not in (17,23,25): continue
        print(line(e))

if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
