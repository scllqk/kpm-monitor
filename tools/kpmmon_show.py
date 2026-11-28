#!/usr/bin/env python3
"""kpm-monitor 事件流解码器 (64B v4.4.x / 128B v4.5.x 自动识别)
用法:
  python3 kpmmon_show.py events.bin [sig|path|all|trace] [uid] [trace_count]
  sig   - 信号/退出类（谁杀的，别加 uid）
  path  - 路径/文件类（App 在扫什么）
  read  - MAPS_SAMPLE/READ_SAMPLE 按(pid,fd)拼成可读串
  proc  - PROC_READ/DIRENT/PTRACE_RET 内容级侦察：拼接 /proc 读取内容、
          标注 needle、列出线程名枚举和 TRACEME 反调试自检
  all   - 全部事件
  trace - 崩溃面包屑：目标事件前 N 个节点（N 默认为 30，第4参数可调）
          第5参数可指定目标，不填=退出/信号类；可填：
          类型名 CLOSE/CONNECT/KILL/SOCKET/EXIT_GROUP ...（大小写不敏感）
          路径或内容子串，如 /proc/self/maps、binder、frida
          seq=1234 精确指定某条事件
  uid   - 可选，按 uid 过滤（trace 模式下同样生效）
"""
import sys, struct

T = {1:"OPENAT", 2:"READLINK", 3:"FACCESS", 4:"FSTAT", 5:"EXECVE",
     6:"SOCKET", 7:"CLONE", 8:"PTRACE", 9:"KILL", 10:"TGKILL", 11:"TKILL",
     12:"EXIT_GROUP", 13:"SIGQUEUE", 14:"TGSIGQUEUE", 15:"LIFECYCLE",
     16:"READCH", 17:"CLOSE", 18:"EXIT", 19:"CONNECT", 20:"SENDTO",
     21:"GETDENTS", 22:"STATX", 23:"READ", 24:"OPENAT2", 25:"MAPS_SAMPLE",
     26:"READ_SAMPLE", 27:"PROC_READ", 28:"DIRENT", 29:"PTRACE_RET",
     30:"PATH_RET", 31:"CLONE_THREAD",
     32:"SIGACTION", 33:"SIGALTSTACK", 34:"SCHEDAFF", 35:"PREAD", 36:"PREAD_SAMPLE",
     37:"PRCTL", 38:"PERSON", 39:"KCMP", 40:"READLINK_SAMPLE"}
SIG = {6:"ABRT", 9:"KILL", 11:"SEGV", 15:"TERM", 19:"STOP", 7:"BUS", 4:"ILL", 8:"FPE"}
SIGTYPES = {9,10,11,12,13,14,18}
PATHTYPES = {1,2,3,4,5,22,24}
# 检测对抗 needle 字典：命中即标注（注入器特征 / 反调试字段 / 目标自定义串）
NEEDLES = ["TracerPid", "tracerpid", "gum-js-loop", "gmain", "gdbus", "pool-frida",
           "frida:rpc", "frida", "gum", "magisk", "apatch", "zygisk", "xposed",
           "lsposed", "riru", "substrate", "/data/adb", "scllqk", "libdatajar",
           "libSdkH", "inject", "ptrace", "27042", "6982"]

def decode_value(typ, d):
    if typ in PATHTYPES | {15}:
        return d.rstrip(b"\0").decode(errors="replace")
    if typ == 17:
        fd = struct.unpack_from("<i", d)[0]
        return f"fd={fd} {d[4:].rstrip(bytes([0])).decode(errors='replace')}"
    if typ in (25, 26):  # 25=MAPS_SAMPLE 26=READ_SAMPLE: fd,len,start(u64) + 64B chunk
        fd, ln = struct.unpack_from("<ii", d)
        start = struct.unpack_from("<Q", d, 8)[0]
        raw = d[16:80]
        sample = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
        tag = "maps_off" if typ == 25 else "read_seq"
        return f"fd={fd} len={ln} {tag}={start} hex={raw.hex()} ascii={sample}"
    if typ == 27:  # PROC_READ: fd(4)|len(4)|off(8)|path(7)@16|content(64)@24
        fd, ln = struct.unpack_from("<ii", d)
        off = struct.unpack_from("<Q", d, 8)[0]
        path = d[16:23].rstrip(b"\0").decode(errors="replace")
        raw = d[24:88]
        sample = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
        hit = " <<<NEEDLE" if any(nd.encode() in raw for nd in NEEDLES) else ""
        return f"fd={fd} len={ln} off={off} path={path!r} hex={raw.hex()} ascii={sample}{hit}"
    if typ == 30:  # PATH_RET: orig_type(4)|ret(8)@4|path(12)@13|statxmask(4)@30
        ot = struct.unpack_from("<i", d)[0]
        ret = struct.unpack_from("<q", d, 4)[0]
        path = d[13:25].rstrip(b"\0").decode(errors="replace")
        flag = " <== HIT(exists)" if ret == 0 else (" <== MISS(ENOENT)" if ret == -2 else "")
        extra = ""
        if ot == 22:  # STATX: 解 mask 里的反篡改字段
            mask = struct.unpack_from("<i", d, 30)[0]
            bits = []
            if mask & 0x800: bits.append("BTIME")   # 创建时间
            if mask & 0x040: bits.append("CTIME")   # 状态改变时间
            if mask & 0x200: bits.append("SIZE")    # 大小
            if bits: extra = f" mask=0x{mask:x}({'+'.join(bits)}) <== ANTI-TAMPER"
        return f"{T.get(ot,'?')}({ot}) ret={ret} path={path!r}{flag}{extra}"
    if typ == 40:  # READLINK_SAMPLE: pid(4)|take(4)@4|inpath(12)@8|target(64)@24
        pid = struct.unpack_from("<i", d)[0]
        take = struct.unpack_from("<i", d, 4)[0]
        inpath = d[8:20].rstrip(b"\0").decode(errors="replace")
        target = d[24:24 + max(0, min(take, 64))].rstrip(b"\0").decode(errors="replace")
        flag = ""
        low = target.lower()
        if "frida" in low or "gum" in low or "socket:" in low: flag = " <<<SUSPECT"
        return f"pid={pid} take={take} in={inpath!r} -> target={target!r}{flag}"
    if typ == 31:  # CLONE_THREAD: flags(8)
        fl = struct.unpack_from("<Q", d)[0]
        return f"flags=0x{fl:x} (CLONE_THREAD)"
    if typ == 32:  # SIGACTION: signum(4)@0 | act_ptr(8)@8
        sig = struct.unpack_from("<i", d)[0]
        act = struct.unpack_from("<Q", d, 8)[0]
        tag = " <== HANDLER-INSTALLED" if act else " (query-only)"
        return f"sig={sig}({SIG.get(sig,'?')}) act=0x{act:x}{tag}"
    if typ == 33:  # SIGALTSTACK: ss_ptr(8)@0
        ss = struct.unpack_from("<Q", d)[0]
        tag = " <== ALTSTACK-ENABLED" if ss else " (disabled/query)"
        return f"ss=0x{ss:x}{tag}"
    if typ == 34:  # SCHEDAFF: pid(4)@0 | cpusetsize(4)@4
        pid, csz = struct.unpack_from("<ii", d)
        return f"pid={pid} cpusetsize={csz}"
    if typ == 35:  # PREAD: fd(4)@0 | count(4)@4 | offset(8)@8
        fd, cnt = struct.unpack_from("<ii", d)
        off = struct.unpack_from("<q", d, 8)[0]
        return f"fd={fd} count={cnt} offset={off}(0x{off:x})"
    if typ == 37:  # PRCTL: option(4)@0 | arg2(8)@8 | arg3(8)@16
        option = struct.unpack_from("<i", d)[0]
        arg2 = struct.unpack_from("<Q", d, 8)[0]
        arg3 = struct.unpack_from("<Q", d, 16)[0]
        OPT = {3:"PR_GET_DUMPABLE", 4:"PR_SET_DUMPABLE", 15:"PR_SET_NAME", 16:"PR_GET_NAME",
               22:"PR_SET_SECCOMP", 23:"PR_GET_SECCOMP", 38:"PR_SET_PTRACER",
               55:"PR_SET_TAGGED_ADDR_CTRL", 0x53564d41:"PR_SET_VMA",
               0x59616d61:"PR_SET_PTRACER_ALL"}
        oname = OPT.get(option, str(option))
        flag = " <== ANTI-DEBUG(dumpable off)" if option == 4 and arg2 == 0 else ""
        flag += " <== SECCOMP" if option in (22, 23) else ""
        flag += " <== ANTI-DEBUG(check dumpable)" if option == 3 else ""
        # PR_SET_VMA(0x53564d41) arg3 指向 VMA 名字符串，bionic 分配器常态，非检测 → 不标注
        return f"option={oname} arg2=0x{arg2:x} arg3=0x{arg3:x}{flag}"
    if typ == 38:  # PERSONALITY: personality(4)@0
        val = struct.unpack_from("<i", d)[0]
        flags = []
        if val & 0x0040000: flags.append("ADDR_NO_RANDOMIZE")
        if val & 0x0080000: flags.append("ADDR_COMPAT_LAYOUT")
        if val & 0x0200000: flags.append("READ_IMPLIES_EXEC")
        note = " <== ANTI-ASLR" if val & 0x0040000 else ""
        return f"personality=0x{val:x} [{'|'.join(flags) or 'default'}]{note}"
    if typ == 39:  # KCMP: pid1(4)@0 | pid2(4)@4 | type(4)@8 | idx1(8)@16 | idx2(8)@24
        pid1, pid2, ktype = struct.unpack_from("<ii i", d)
        idx1 = struct.unpack_from("<Q", d, 16)[0]
        idx2 = struct.unpack_from("<Q", d, 24)[0]
        KT = {0:"KCMP_FILE", 1:"KCMP_VM", 2:"KCMP_FILES", 3:"KCMP_FS", 4:"KCMP_SIGHAND",
              5:"KCMP_SYSVSEM", 6:"KCMP_IO", 7:"KCMP_EPOLL_TFD"}
        kname = KT.get(ktype, str(ktype))
        flag = " <== ANTI-INJECT(shared VM?)" if ktype == 1 and pid1 != pid2 else ""
        return f"pid1={pid1} pid2={pid2} type={kname} idx1={idx1} idx2={idx2}{flag}"
    if typ == 36:  # PREAD_SAMPLE: fd(4)|len(4)|off(8)|content(64)@24
        fd, ln = struct.unpack_from("<ii", d)
        off = struct.unpack_from("<q", d, 8)[0]
        raw = d[24:88]
        sample = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
        hit = " <<<NEEDLE" if any(nd.encode() in raw for nd in NEEDLES) else ""
        return f"fd={fd} len={ln} fileoff={off}(0x{off:x}) ascii={sample}{hit}"
    if typ == 28:  # DIRENT: fd(4)|pid(4)|d_name(40)@8
        fd, dp = struct.unpack_from("<ii", d)
        name = d[8:48].rstrip(b"\0").decode(errors="replace")
        return f"fd={fd} pid={dp} d_name={name!r}"
    if typ == 29:  # PTRACE_RET: req(4)|ret(8)@4|name@12
        req, ret = struct.unpack_from("<iq", d)
        name = d[12:].rstrip(b"\0").decode(errors="replace")
        flag = " <== TRACEME-FAIL(anti-debug)" if req == 0 and ret < 0 else ""
        return f"req={req}({name}) ret={ret}{flag}"
    if typ == 23:
        fd, ln = struct.unpack_from("<ii", d)
        return f"fd={fd} len={ln} {d[8:].rstrip(bytes([0])).decode(errors='replace')}"
    if typ == 16:
        return "fd=%d events=%d" % struct.unpack_from("<ii", d)
    if typ in (9,10,11,13,14):
        p,t,s = struct.unpack_from("<iiI", d)
        base = f"pid={p} tid={t} sig={s}({SIG.get(s,'?')})"
        # v5.5.4: pc/lr/fp/sp@12/20/28/36 (KILL_SITE 调用者回溯)
        pc = struct.unpack_from("<Q", d, 12)[0] if len(d) >= 20 else 0
        lr = struct.unpack_from("<Q", d, 20)[0] if len(d) >= 28 else 0
        fp = struct.unpack_from("<Q", d, 28)[0] if len(d) >= 36 else 0
        sp = struct.unpack_from("<Q", d, 36)[0] if len(d) >= 44 else 0
        if pc:  base += f" pc=0x{pc:x}"
        if lr:  base += f" lr=0x{lr:x}"
        if fp:  base += f" fp=0x{fp:x}"
        if sp:  base += f" sp=0x{sp:x}"
        return base
    if typ in (12,18):
        return "code=%d" % struct.unpack_from("<i", d)[0]
    if typ == 19:
        # sockaddr_in: family(2)@0 port(2)@2(大端) addr(4)@4
        fam, port_be = struct.unpack_from("<HH", d)
        port = ((port_be & 0xff) << 8) | (port_be >> 8)
        fd = struct.unpack_from("<i", d, 16)[0]
        extra = ""
        if port in (27042, 0x6982): extra = " <== FRIDA-PORT"
        if fam == 2:  # AF_INET
            ip = ".".join(str(b) for b in d[4:8])
            return f"AF_INET {ip}:{port} fd={fd}{extra}"
        return "sockaddr=" + d[:16].hex() + f" fd={fd}{extra}"
    if typ in (20,21):
        a,bb = struct.unpack_from("<ii", d)
        return f"fd={a} n={bb}"
    if typ == 7:  # CLONE_PROC: ulong flags@0（与 CLONE_THREAD 的 flags 同布局）
        fl = struct.unpack_from("<Q", d)[0]
        return f"flags=0x{fl:x} (CLONE_PROC)"
    if typ == 8:  # PTRACE: req(4)@0 | tpid(4)@4 | "REQ=name"@8
        req, tpid = struct.unpack_from("<ii", d)
        name = d[8:].rstrip(b"\0").decode(errors="replace")
        flag = " <== TRACEME(anti-debug self-check)" if req == 0 else ""
        return f"req={req}({name}) tpid={tpid}{flag}"
    if typ in (6, 24):  # SOCKET / OPENAT2: domain,type,proto（24 当前无发出点）
        dom, ty, proto = struct.unpack_from("<III", d)
        dn = {1:"AF_UNIX",2:"AF_INET",10:"AF_INET6",16:"AF_NETLINK"}.get(dom,str(dom))
        tn = {1:"STREAM",2:"DGRAM",3:"RAW"}.get(ty & 0xff,str(ty))
        return f"domain={dom}({dn}) type={ty}({tn}) proto={proto}"
    return d.rstrip(b"\0").hex()[:80]

def main():
    if len(sys.argv) < 2:
        print(__doc__); return
    mode = sys.argv[2] if len(sys.argv) > 2 else "sig"
    uidf = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else None
    count = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else 30
    target = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] else None
    b = open(sys.argv[1], "rb").read()
    def seq_ok(stride):
        if len(b) < stride * 3:
            # 少于3条无法用递增 seq 判定：退化为按文件能否整除 stride 判断
            # （旧逻辑一律判 64B，导致小文件里 type>=32 的新事件解码错位崩溃）
            return len(b) % stride == 0 and len(b) >= stride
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
        return f"{mark}{seq:6d} u{uid:<6d} p{pid:<6d} {str(T.get(typ,'TYPE%d'%typ)):11s} x{n:<4d} {comm:16s} {val}"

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

    if mode == "proc":
        # 内容级侦察：PROC_READ 按 (pid,fd,path) 拼串 + needle 标注；
        # DIRENT 列线程/目录名；PTRACE_RET 单独列出 TRACEME 反调试。
        from collections import defaultdict
        streams = defaultdict(list)
        dirents, ptraces = [], []
        for ts, uid, pid, seq, typ, n, comm, val in E:
            if typ == 27:
                try:
                    fd = int(val.split("fd=")[1].split()[0])
                    path = val.split("path=")[1].split()[0].strip("'")
                    hx = val.split("hex=")[1].split()[0]
                    off = int(val.split("off=")[1].split()[0])
                    streams[(pid, fd, path)].append((off, bytes.fromhex(hx)))
                except (IndexError, ValueError): continue
            elif typ == 28:
                name = val.split("d_name=")[1].split("]")[0].strip("'") if "d_name=" in val else "?"
                dirents.append((pid, comm, name))
            elif typ == 29:
                ptraces.append((pid, comm, val))
        for (pid, fd, path), chunks in sorted(streams.items()):
            chunks.sort()
            blob = b"".join(c for _, c in chunks)
            hits = [nd for nd in NEEDLES if nd.encode() in blob]
            hit_tag = ("  <<< NEEDLE: " + ",".join(hits)) if hits else ""
            print(f"=== pid={pid} fd={fd} path={path} bytes={len(blob)}{hit_tag} ===")
            # 可打印串切分
            runs, cur = [], bytearray()
            for ch in blob:
                if 32 <= ch < 127 or ch in (9, 10): cur.append(ch)
                else:
                    if len(cur) >= 3: runs.append(cur.decode(errors="replace"))
                    cur = bytearray()
            if len(cur) >= 3: runs.append(cur.decode(errors="replace"))
            for s in runs[:40]: print("  " + s.replace("\t", " ").replace("\n", " "))
        if dirents:
            print(f"--- DIRENT ({len(dirents)}) ---")
            for pid, comm, name in dirents[:60]:
                hit = " <<<" if any(nd.lower() in name.lower() for nd in NEEDLES) else ""
                print(f"  pid={pid} {comm:16s} d_name={name!r}{hit}")
        if ptraces:
            print(f"--- PTRACE_RET ({len(ptraces)}) ---")
            for pid, comm, val in ptraces[:40]:
                print(f"  pid={pid} {comm:16s} {val}")
        if not streams and not dirents and not ptraces:
            print("没有 PROC_READ/DIRENT/PTRACE_RET 事件——确认 v4.9.0+ 已加载并复现了检测行为")
        return

    if mode == "read":
        # 按 (pid,fd) 把采样块按 seq 顺序拼成字节流，再按可打印串切分。
        # 逐字节 read 的 64B 块里，有效字节是每次 read 写入的那 len 字节顺序排列，
        # 拼接即还原被扫描的原文（如 /proc/self/maps 行或检测 needle）。
        from collections import defaultdict
        groups = defaultdict(list)
        for ts, uid, pid, seq, typ, n, comm, val in E:
            if typ not in (25, 26): continue
            # val: "fd=N len=M maps_off/read_seq=S hex=<hex> ascii=..."
            try:
                fd = int(val.split("fd=")[1].split()[0])
                hx = val.split("hex=")[1].split()[0]
                groups[(pid, fd)].append((seq, bytes.fromhex(hx)))
            except (IndexError, ValueError):
                continue
        for (pid, fd), chunks in sorted(groups.items()):
            chunks.sort()
            blob = b"".join(c for _, c in chunks)
            # 切出可打印 ASCII 串（长度>=4）
            runs, cur = [], bytearray()
            for ch in blob:
                if 32 <= ch < 127:
                    cur.append(ch)
                else:
                    if len(cur) >= 4: runs.append(cur.decode(errors="replace"))
                    cur = bytearray()
            if len(cur) >= 4: runs.append(cur.decode(errors="replace"))
            print(f"=== pid={pid} fd={fd} chunks={len(chunks)} bytes={len(blob)} ===")
            for s in runs:
                print("  " + s)
        if not groups:
            print("没有 READ_SAMPLE/MAPS_SAMPLE 事件——确认采样版已加载并复现了扫描")
        return

    for e in E:
        if mode == "sig" and e[4] not in SIGTYPES: continue
        if mode == "path" and e[4] not in PATHTYPES and e[4] not in (6,17,19,23,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39): continue
        print(line(e))

if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
