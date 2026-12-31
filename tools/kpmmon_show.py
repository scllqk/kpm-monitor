#!/usr/bin/env python3
"""kpm-monitor 事件流解码器 (64B v4.4.x / 128B v4.5.x 自动识别)
用法:
  python3 kpmmon_show.py events.bin [sig|path|all|trace|proc|read] [uid] [count] [target]
  python3 kpmmon_show.py a.bin b.bin ... all --maps maps.txt --jsonl
  python3 kpmmon_show.py after.bin --summary --maps maps.txt
  python3 kpmmon_show.py after.bin --summary-diff before.bin --maps maps.txt
  python3 kpmmon_show.py after.bin --handoff --maps maps.txt
  python3 kpmmon_show.py after.bin --profile --btf ~/Downloads/btf-inspect/detached-btf-419 --uname $(uname -r)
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
  多输入文件：按 seq 升序合并并按 seq 去重（增量 dump 的重叠段只保留一条）。
  --maps FILE    - /proc/<pid>/maps 或 tombstone 文件，把 CALLER(40) 与
                   信号类(9,10,11,13,14) 的 pc/lr 解析成 lib.so+0xoff
  --jsonl        - 每行输出一个事件 JSON 对象
  --summary      - 按类型统计、needle FACCESS/OPENAT/PATH_RET HIT-vs-ENOENT、
                   信号/退出清单与检测项汇总
  --summary-diff BEFORE - 与 before dump 比较，列出新增/消失的检测项与 KILL 是否消失
  --handoff      - 从已解析 pc 输出可直接执行的 stackplz / ktrace 断点命令
  --cntfrq HZ    - cntvct_el0 频率(Hz)，LIFECYCLE ts=cntvct 时把 cycle ts 换算为 ns/msec
  --t0 EPOCH     - 相对时间基准（Unix 秒/毫秒或 ISO8601），对齐到墙钟时间
  --collapse-cross-cpu - 合并相邻同 (type,uid,pid,comm,value) 的跨 CPU 重复事件为 xN 行
  --report       - 反调试链报告：按 pid/thread + pPID#gGEN 代际分组，串起
                   needle -> PATH_RET -> CALLER/STACK -> KILL_SITE -> EXIT_GROUP
  --fingerprint-out PATH - 导出检测面指纹 JSON（needle 路径、命中/未命中计数、pc 簇）
  --meta-in FILE - 读取 dump --meta 生成的 meta.json（自动补 cntfrq/maps/t0）
"""
import sys, struct, json, re, os, posixpath, datetime, socket, hashlib

# Optional host-side typed decoding from detached BTF (scllqk/Mystic-Kernel-BTF).
_BTF = None
_BTF_LABEL = ""
_BTF_AF = {0: "AF_UNSPEC", 1: "AF_UNIX", 2: "AF_INET", 10: "AF_INET6",
           17: "AF_PACKET", 38: "AF_NETLINK"}


def configure_btf(path, uname=None):
    global _BTF, _BTF_LABEL
    try:
        from btf import BTF
        _BTF = BTF(path, uname=uname)
        _BTF_LABEL = (os.path.basename(_BTF.btf_path) if _BTF.btf_path
                      else os.path.basename(_BTF.h_path))
        return _BTF
    except Exception as e:
        print(f"--btf load failed: {e}", file=sys.stderr)
        raise SystemExit(2)

from collections import namedtuple, defaultdict, Counter

T = {1:"OPENAT", 2:"READLINK", 3:"FACCESS", 4:"FSTAT", 5:"EXECVE",
     6:"SOCKET", 7:"CLONE", 8:"PTRACE", 9:"KILL", 10:"TGKILL", 11:"TKILL",
     12:"EXIT_GROUP", 13:"SIGQUEUE", 14:"TGSIGQUEUE", 15:"LIFECYCLE",
     16:"READCH", 17:"CLOSE", 18:"EXIT", 19:"CONNECT", 20:"SENDTO",
     21:"GETDENTS", 22:"STATX", 23:"READ", 25:"MAPS_SAMPLE",
     26:"READ_SAMPLE", 27:"PROC_READ", 28:"DIRENT", 29:"PTRACE_RET",
     30:"PATH_RET", 31:"CLONE_THREAD",
     32:"SIGACTION", 33:"SIGALTSTACK", 34:"SCHEDAFF", 35:"PREAD", 36:"PREAD_SAMPLE",
     37:"PRCTL", 38:"PERSON", 40:"CALLER",
     41:"STACK", 42:"CLONE_RET", 43:"MINCORE", 44:"PIDFD_SIGNAL",
     45:"MPROTECT", 46:"MMAP", 47:"IOCTL", 48:"FCNTL", 49:"BIND",
     50:"GETSOCKOPT", 51:"ACCEPT4", 52:"SIGPROCMASK", 53:"WAIT4", 54:"PROCVMREAD",
     55:"READ_FULL",
     56:"SENDMSG", 57:"RECVFROM", 58:"RECVMSG", 59:"READV", 60:"PREADV",
     61:"PREADV2", 62:"SENDFILE", 63:"SPLICE", 64:"COPY_FILE_RANGE",
     65:"GETSOCKNAME", 66:"GETPEERNAME", 67:"FULL_META", 68:"PROCVMWRITE",
     69:"STACK_EXT", 70:"CONTENT_RANGE"}
SIG = {6:"ABRT", 9:"KILL", 11:"SEGV", 15:"TERM", 19:"STOP", 7:"BUS", 4:"ILL", 8:"FPE"}
SIGTYPES = {9,10,11,12,13,14,18,44}
SIG_PC_TYPES = {9,10,11,13,14}
PATHTYPES = {1,2,3,4,5,22,24}
CALLER_TYPES = {40,41}
PC_TYPES = CALLER_TYPES | SIG_PC_TYPES
JIFFIES_HZ = 100          # 旧版 jiffies 时间戳默认频率（仅 --t0 换算时使用）
CLONE_THREAD_FLAG = 0x00010000
# CALLER(type 40) tag = 原始 syscall 事件类型号（v5.7.2+）
CALLER_TAGS = {1:"OPENAT", 2:"GETDENTS", 3:"FACCESS",
               4:"READLINK", 5:"FSTAT", 22:"STATX"}
# 检测对抗 needle 字典：命中即标注（注入器特征 / 反调试字段 / 目标自定义串）
NEEDLES = ["TracerPid", "tracerpid", "gum-js-loop", "gmain", "gdbus", "pool-frida",
           "frida:rpc", "frida", "gum", "magisk", "apatch", "zygisk", "xposed",
           "lsposed", "riru", "substrate", "/data/adb", "scllqk", "libdatajar",
           "libSdkH", "inject", "ptrace", "27042", "6982"]
# 路径类 needle：反调试高频探测路径也计入 needle HIT-vs-ENOENT 统计
PATH_NEEDLES = NEEDLES + ["/proc/self/maps", "/proc/self/status", "/proc/self/task",
                          "/proc/thread-self/status", "/proc/self/modules",
                          "/proc/self/mountinfo", "/proc/self/pagemap", "/proc/net/tcp"]
def path_hits(p):
    return tuple(nd for nd in PATH_NEEDLES if nd.lower() in p.lower())
DETECT_MARKERS = ("<<<NEEDLE", "<== HIT", "<== MISS", "<== ANTI",
                  "<== TRACEME", "<== FRIDA-PORT", "<== HANDLER", "<== ALTSTACK")
MODES = {"sig", "path", "all", "trace", "proc", "read"}

Event = namedtuple("Event",
    "ts uid pid seq typ n comm val raw pc lr fp sp pc_sym lr_sym "
    "path ret sig code caller_tag orig_type hits "
    "frames stack_pid clone_child clone_parent clone_flags collapse compat",
    defaults=(b"", 0, 0, 0, 0, 0, 0, "", "", 0, 0, 0, 0, (), 0,
              (), 0, 0, 0, 0, 0, 0))

def _stack_val(d, frames=None):
    if len(d) < 24:
        return ""
    tag, spid = struct.unpack_from("<iI", d)
    pc, lr = struct.unpack_from("<QQ", d, 8)
    cnt = d[80] if len(d) > 80 else 0
    mode = d[81] if len(d) > 81 else 0
    if frames is None:
        frames = struct.unpack_from("<7Q", d, 24)[:min(cnt, 7)]
    nm = CALLER_TAGS.get(tag, str(tag))
    fr = ",".join(f"0x{x:x}" for x in frames)
    src = "sp-scan" if mode else "fp"
    return (f"stack={nm}({tag}) pid={spid} pc=0x{pc:x} lr=0x{lr:x} "
            f"mode={src} count={len(frames)} frames=[{fr}]")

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
    if typ == 40:  # CALLER: tag(4)|pad(4)|pc(8)@8|lr(8)@16|path(64)@24
        tag = struct.unpack_from("<i", d)[0]
        pc, lr = struct.unpack_from("<QQ", d, 8)
        path = d[24:].split(b"\0")[0].decode(errors="replace")
        nm = CALLER_TAGS.get(tag, str(tag))
        return f"caller={nm} pc=0x{pc:x} lr=0x{lr:x} path={path}"
    if typ == 41:  # STACK(v6/v7.11): tag(4)|pid(4)@4|pc(8)@8|lr(8)@16|7 frames(8)@24|count@80|mode@81
        return _stack_val(d)
    if typ == 69:  # STACK_EXT(v7.11): tag(4)|count(4)@4|10 frames@8
        tag, cnt = struct.unpack_from("<iI", d)
        frames = struct.unpack_from("<10Q", d, 8)[:min(cnt, 10)]
        fr = ",".join(f"0x{x:x}" for x in frames)
        return f"STACK_EXT count={cnt} frames=[{fr}]"
    if typ == 70:  # CONTENT_RANGE(v7.11): fd(4)@0|op(4)@4|offset(8)@8|len(8)@16|path[64]@24
        fd, op = struct.unpack_from("<ii", d)
        off, ln = struct.unpack_from("<QQ", d, 8)
        pth = d[24:].rstrip(b"\0").decode(errors="replace")
        OPS = {1: "sendfile", 2: "splice", 3: "copy_file_range", 4: "mmap"}
        return f"op={OPS.get(op, op)} fd={fd} offset={off} len={ln} path={pth}"
    if typ == 42:  # CLONE_RET(v6.0): child_pid(4)@0|parent_pid(4)@4|flags(8)@8
        child, parent = struct.unpack_from("<ii", d)
        flags = struct.unpack_from("<Q", d, 8)[0]
        kind = "CLONE_THREAD" if flags & CLONE_THREAD_FLAG else "CLONE_PROC"
        return f"child={child} parent={parent} flags=0x{flags:x} ({kind})"
    if typ == 43:  # MINCORE(v6.0): addr(8)@0|len(8)@8
        addr, ln = struct.unpack_from("<QQ", d)
        return f"addr=0x{addr:x} len={ln}(0x{ln:x})"
    if typ == 44:  # PIDFD_SIGNAL(v6.0): pidfd(4)@0|sig(4)@4|flags(4)@8
        pidfd, sig, flags = struct.unpack_from("<iii", d)
        return f"pidfd={pidfd} sig={sig}({SIG.get(sig,'?')}) flags=0x{flags:x}"
    if typ == 56:  # SENDMSG(v7.0.4): fd, msg*, flags
        fd, msg, fl = struct.unpack_from("<QQQ", d)
        return f"fd={fd} msg=0x{msg:x} flags=0x{fl:x}"
    if typ == 57:  # RECVFROM(v7.0.4): fd, buf, len, flags, addr*, addrlen*
        fd, buf, ln, fl, addr, alen = struct.unpack_from("<QQQQQQ", d)
        return f"fd={fd} buf=0x{buf:x} len={ln} flags=0x{fl:x} addr=0x{addr:x} addrlen=0x{alen:x}"
    if typ == 58:  # RECVMSG(v7.0.4): fd, msg*, flags
        fd, msg, fl = struct.unpack_from("<QQQ", d)
        return f"fd={fd} msg=0x{msg:x} flags=0x{fl:x}"
    if typ == 59:  # READV(v7.0.4): fd, iov*, iovcnt
        fd, iov, cnt = struct.unpack_from("<QQQ", d)
        return f"fd={fd} iov=0x{iov:x} iovcnt={cnt}"
    if typ == 60:  # PREADV(v7.0.4): fd, iov*, iovcnt, pos
        fd, iov, cnt, pos = struct.unpack_from("<QQQQ", d)
        return f"fd={fd} iov=0x{iov:x} iovcnt={cnt} off={pos}"
    if typ == 61:  # PREADV2(v7.0.4): fd, iov*, iovcnt, pos, flags
        fd, iov, cnt, pos, fl = struct.unpack_from("<QQQQQ", d)
        return f"fd={fd} iov=0x{iov:x} iovcnt={cnt} off={pos} flags=0x{fl:x}"
    if typ == 62:  # SENDFILE(v7.0.4): out_fd, in_fd, offset*, count
        outfd, infd, offp, cnt = struct.unpack_from("<QQQQ", d)
        return f"out_fd={outfd} in_fd={infd} offset=0x{offp:x} count={cnt}"
    if typ == 63:  # SPLICE(v7.0.4): fd_in, off_in*, fd_out, off_out*, len, flags
        fi, oi, fo, oo, ln, fl = struct.unpack_from("<QQQQQQ", d)
        return f"fd_in={fi} off_in=0x{oi:x} fd_out={fo} off_out=0x{oo:x} len={ln} flags=0x{fl:x}"
    if typ == 64:  # COPY_FILE_RANGE(v7.0.4): fd_in, off_in*, fd_out, off_out*, len, flags
        fi, oi, fo, oo, ln, fl = struct.unpack_from("<QQQQQQ", d)
        return f"fd_in={fi} off_in=0x{oi:x} fd_out={fo} off_out=0x{oo:x} len={ln} flags=0x{fl:x}"
    if typ == 65:  # GETSOCKNAME(v7.0.4): fd, addr*, addrlen*
        fd, addr, alen = struct.unpack_from("<QQQ", d)
        return f"fd={fd} addr=0x{addr:x} addrlen=0x{alen:x}"
    if typ == 66:  # GETPEERNAME(v7.0.4): fd, addr*, addrlen*
        fd, addr, alen = struct.unpack_from("<QQQ", d)
        return f"fd={fd} addr=0x{addr:x} addrlen=0x{alen:x}"
    if typ == 67:  # FULL_META(v7.0.8): fd(4)@0 | stream(4)@4 | path[80]@8
        fd, sid = struct.unpack_from("<iI", d)
        pth = d[8:].rstrip(b"\0").decode(errors="replace")
        return f"fd={fd} stream={sid} path={pth}"
    if typ == 55:  # READ_FULL(v7.0.3): fd(4)|len(4)|off(u64)@8|chunk(4)@16|flags(4)@20|data[64]@24
        fd, ln = struct.unpack_from("<ii", d)
        off = struct.unpack_from("<Q", d, 8)[0]
        chunk, flags = struct.unpack_from("<II", d, 16)
        raw = d[24:24 + (ln if 0 < ln <= 64 else 64)]
        sample = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
        return (f"fd={fd} len={ln} off={off} chunk={chunk} flags={flags} "
                f"hex={raw.hex()} ascii={sample}")
    if typ == 45:  # MPROTECT(v7.0.2): addr,len,prot (u64 slots)
        addr, ln, prot = struct.unpack_from("<QQQ", d)
        pn = {0:"PROT_NONE",1:"R",2:"W",3:"RW",4:"X",5:"RX",6:"WX",7:"RWX"}.get(prot, str(prot))
        rwx = " <<<RWX" if (prot & 4) and (prot & 2) else ""
        return f"addr=0x{addr:x} len=0x{ln:x} prot=0x{prot:x}({pn}){rwx}"
    if typ == 46:  # MMAP(v7.0.2): addr,len,prot,flags,fd,off
        addr, ln, prot, flags, fd, off = struct.unpack_from("<QQQQqQ", d)
        pn = {0:"PROT_NONE",1:"R",2:"W",3:"RW",4:"X",5:"RX",6:"WX",7:"RWX"}.get(prot, str(prot))
        return (f"addr=0x{addr:x} len=0x{ln:x} prot=0x{prot:x}({pn}) "
                f"flags=0x{flags:x} fd={fd} off=0x{off & 0xffffffffffffffff:x}")
    if typ == 47:  # IOCTL(v7.0.2): fd,req,arg
        fd, req, arg = struct.unpack_from("<QQQ", d)
        return f"fd={fd} req=0x{req:x} arg=0x{arg:x}"
    if typ == 48:  # FCNTL(v7.0.2): fd,cmd,arg
        fd, cmd, arg = struct.unpack_from("<QQQ", d)
        CMDS = {0:"F_DUPFD",1:"F_GETFD",2:"F_SETFD",3:"F_GETFL",4:"F_SETFL",
                5:"F_GETLK",6:"F_SETLK",7:"F_SETLKW",10:"F_DUPFD_CLOEXEC"}
        return f"fd={fd} cmd={cmd}({CMDS.get(cmd,'?')}) arg=0x{arg:x}"
    if typ == 49:  # BIND(v7.0.2): fd,sockaddr_ptr,addrlen
        fd, sa, alen = struct.unpack_from("<QQQ", d)
        return f"fd={fd} sockaddr=0x{sa:x} addrlen={alen}"
    if typ == 50:  # GETSOCKOPT(v7.0.2): fd,level,optname,optval
        fd, lvl, opt, val = struct.unpack_from("<QQQQ", d)
        return f"fd={fd} level={lvl} optname={opt} optval=0x{val:x}"
    if typ == 51:  # ACCEPT4(v7.0.2): fd,peerlen,flags
        fd, plen, flags = struct.unpack_from("<QQQ", d)
        return f"fd={fd} peerlen={plen} flags=0x{flags:x}"
    if typ == 52:  # SIGPROCMASK(v7.0.2): how,set,oldset
        how, st, old = struct.unpack_from("<QQQ", d)
        HN = {0:"SIG_BLOCK",1:"SIG_UNBLOCK",2:"SIG_SETMASK"}
        return f"how={how}({HN.get(how,'?')}) set=0x{st:x} oldset=0x{old:x}"
    if typ == 53:  # WAIT4(v7.0.2): pid,status_ptr,options,rusage
        pid, st, opt, ru = struct.unpack_from("<QqQQ", d)
        return f"pid={pid} status=0x{st:x} options=0x{opt:x} rusage=0x{ru:x}"
    if typ in (54, 68):  # PROCVMREAD/PROCVMWRITE(v7.0.2/v7.10.0): pid,liovcnt,riovcnt,flags
        pid, li, ri, fl = struct.unpack_from("<QQQQ", d)
        return f"pid={pid} liovcnt={li} riovcnt={ri} flags=0x{fl:x}"
    if typ == 30:  # PATH_RET: orig_type(4)|ret(8)@4|statxmask(4)@12|path(60)@16
        ot = struct.unpack_from("<i", d)[0]
        ret = struct.unpack_from("<q", d, 4)[0]
        path = d[16:76].rstrip(b"\0").decode(errors="replace")
        flag = " <== HIT(exists)" if ret == 0 else (" <== MISS(ENOENT)" if ret == -2 else "")
        extra = ""
        if ot == 22:  # STATX: 解 mask 里的反篡改字段
            mask = struct.unpack_from("<i", d, 12)[0]
            bits = []
            if mask & 0x800: bits.append("BTIME")   # 创建时间
            if mask & 0x040: bits.append("CTIME")   # 状态改变时间
            if mask & 0x200: bits.append("SIZE")    # 大小
            if bits: extra = f" mask=0x{mask:x}({'+'.join(bits)}) <== ANTI-TAMPER"
        return f"{T.get(ot,'?')}({ot}) ret={ret} path={path!r}{flag}{extra}"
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
        if _BTF and _BTF.struct_members("sockaddr_in"):
            off = {m[0]: m[1] for m in _BTF.struct_members("sockaddr_in")}
            off_u = {m[0]: m[1] for m in _BTF.struct_members("sockaddr_un")}
            fam = struct.unpack_from("<H", d, off.get("sin_family", 0))[0]
            port_be = struct.unpack_from("<H", d, off.get("sin_port", 2))[0]
            port = ((port_be & 0xff) << 8) | (port_be >> 8)
            fn = _BTF_AF.get(fam, f"AF_{fam}")
            if fam == 2:
                aoff = off.get("sin_addr", 4)
                ip = ".".join(str(b) for b in d[aoff:aoff + 4])
                return f"{fn}(BTF) {ip}:{port} fd={fd}{extra}"
            if fam == 10 and _BTF.struct_members("sockaddr_in6"):
                o6 = {m[0]: m[1] for m in _BTF.struct_members("sockaddr_in6")}
                a6 = o6.get("sin6_addr", 8)
                p6 = struct.unpack_from(">H", d, o6.get("sin6_port", 2))[0]
                ip6 = socket.inet_ntop(socket.AF_INET6, d[a6:a6 + 16])
                return f"{fn}(BTF) [{ip6}]:{p6} fd={fd}{extra}"
            if fam == 1:
                poff = off_u.get("sun_path[108]", 2)
                path = d[poff:].split(b"\0")[0].decode(errors="replace")
                return f"{fn}(BTF) {path!r} fd={fd}{extra}"
            return f"{fn}(BTF) sockaddr={d[:16].hex()} fd={fd}{extra}"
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
    if typ == 6:  # SOCKET: domain,type,proto
        dom, ty, proto = struct.unpack_from("<III", d)
        if _BTF:
            dn = _BTF_AF.get(dom) or _BTF.enum_name(dom, "AF_") or f"AF_{dom}"
            tn = _BTF.enum_name(ty & 0xFFFF, "SOCK_") or f"SOCK_{ty & 0xFFFF}"
            fl = [s for bit, s in ((0x80000, "SOCK_CLOEXEC"), (0x800, "SOCK_NONBLOCK")) if ty & bit]
            if fl: tn += "|" + "|".join(fl)
            pn = _BTF.enum_name(proto, "IPPROTO_") or f"IPPROTO_{proto}"
            return f"domain={dom}({dn}) type={ty}({tn}) proto={proto}({pn}) [BTF]"
        dn = {1:"AF_UNIX",2:"AF_INET",10:"AF_INET6",16:"AF_NETLINK"}.get(dom,str(dom))
        tn = {1:"STREAM",2:"DGRAM",3:"RAW"}.get(ty & 0xff,str(ty))
        return f"domain={dom}({dn}) type={ty}({tn}) proto={proto}"
    return d.rstrip(b"\0").hex()[:80]

# ---------- 文件读取 / 多文件 seq 合并 ----------

def detect_stride(b):
    """沿用旧逻辑：用前 3 条 seq 递增判定 128B，否则 64B。"""
    def seq_ok(stride):
        if len(b) < stride * 3:
            return len(b) % stride == 0 and len(b) >= stride
        s = [struct.unpack_from("<I", b, k * stride + 16)[0] for k in range(3)]
        return s[1] == s[0] + 1 and s[2] == s[1] + 1
    return 128 if seq_ok(128) else 64

def _meta(typ, d):
    """从 payload 中提取结构化字段，供 summary/jsonl/maps/handoff 使用。"""
    kw = {}
    if typ in PATHTYPES | {15}:
        kw["path"] = d.rstrip(b"\0").decode(errors="replace")
    elif typ == 17:
        kw["path"] = d[4:].rstrip(b"\0").decode(errors="replace")
    elif typ == 23:
        kw["path"] = d[8:].rstrip(b"\0").decode(errors="replace")
    elif typ == 27:
        kw["path"] = d[16:23].rstrip(b"\0").decode(errors="replace")
        kw["hits"] = tuple(nd for nd in NEEDLES if nd.encode() in d[24:88])
    elif typ == 36:
        kw["hits"] = tuple(nd for nd in NEEDLES if nd.encode() in d[24:88])
    elif typ == 28:
        name = d[8:48].rstrip(b"\0").decode(errors="replace")
        kw["hits"] = tuple(nd for nd in NEEDLES if nd.lower() in name.lower())
    elif typ == 30 and len(d) >= 16:
        kw["orig_type"] = struct.unpack_from("<i", d)[0]
        kw["ret"] = struct.unpack_from("<q", d, 4)[0]
        kw["path"] = d[16:76].rstrip(b"\0").decode(errors="replace")
    elif typ == 40 and len(d) >= 24:
        kw["caller_tag"] = struct.unpack_from("<i", d)[0]
        kw["pc"] = struct.unpack_from("<Q", d, 8)[0]
        kw["lr"] = struct.unpack_from("<Q", d, 16)[0]
        kw["path"] = d[24:].split(b"\0")[0].decode(errors="replace")
    elif typ == 41 and len(d) >= 24:
        tag, spid = struct.unpack_from("<iI", d)
        pc, lr = struct.unpack_from("<QQ", d, 8)
        cnt = d[80] if len(d) > 80 else 0
        frames = struct.unpack_from("<7Q", d, 24)[:min(cnt, 7)]
        kw["caller_tag"] = tag
        kw["stack_pid"] = spid
        kw["pc"] = pc
        kw["lr"] = lr
        kw["frames"] = frames
        if frames: kw["fp"] = frames[0]
    elif typ == 42 and len(d) >= 16:
        kw["clone_child"], kw["clone_parent"] = struct.unpack_from("<ii", d)
        kw["clone_flags"] = struct.unpack_from("<Q", d, 8)[0]
    elif typ == 44 and len(d) >= 8:
        kw["sig"] = struct.unpack_from("<i", d, 4)[0]
    elif typ in SIG_PC_TYPES and len(d) >= 12:
        kw["sig"] = struct.unpack_from("<I", d, 8)[0]
        if len(d) >= 20: kw["pc"] = struct.unpack_from("<Q", d, 12)[0]
        if len(d) >= 28: kw["lr"] = struct.unpack_from("<Q", d, 20)[0]
        if len(d) >= 36: kw["fp"] = struct.unpack_from("<Q", d, 28)[0]
        if len(d) >= 44: kw["sp"] = struct.unpack_from("<Q", d, 36)[0]
    elif typ in (12, 18) and len(d) >= 4:
        kw["code"] = struct.unpack_from("<i", d)[0]
    if kw.get("path") and not kw.get("hits"):
        kw["hits"] = path_hits(kw["path"])
    return kw

def read_events(path):
    with open(path, "rb") as f:
        b = f.read()
    esz = detect_stride(b)
    if esz == 64:
        print("提示: 旧版 64B 事件格式，新事件类型解码可能不全", file=sys.stderr)
    out = []
    prev_seq = None
    wrap_add = 0
    for i in range(len(b) // esz):
        o = i * esz
        ts, uid, pid, rseq, rtyp, n = struct.unpack_from("<QIIIHH", b, o)
        # v7.11.0/v7.12.0: uint32 seq 回绕处理；宿主合成内容事件 comm=kpmfetch 不参与回绕
        synthetic = b[o + 24:o + 40].startswith(b"kpmfetch")
        if (not synthetic and prev_seq is not None and rseq < prev_seq and
                (prev_seq - rseq) > 0x40000000 and rseq < 0x40000000):
            wrap_add += (1 << 32)
        if not synthetic:
            prev_seq = rseq
        seq = rseq if synthetic else rseq + wrap_add
        compat = 1 if (rtyp & 0x8000) else 0   # v7.0.9: type bit15 = 32 位 compat 任务
        typ = rtyp & 0x7FFF
        d = b[o+40:o+esz]
        comm = b[o+24:o+40].rstrip(b"\0").decode(errors="replace")
        val = decode_value(typ, d)
        out.append(Event(ts, uid, pid, seq, typ, n, comm, val, d, compat=compat, **_meta(typ, d)))
    # v7.11.0: STACK_EXT(69) 合并进紧邻的 STACK(41) 事件（最多 17 帧）
    merged = []
    for e in out:
        if (e.typ == 69 and len(e.raw) >= 8 and merged and
                merged[-1].typ == 41 and merged[-1].pid == e.pid and
                len(merged[-1].frames) < 17):
            _tag, cnt = struct.unpack_from("<iI", e.raw)
            extra = struct.unpack_from("<10Q", e.raw, 8)[:min(cnt, 10)]
            prev = merged[-1]
            fr = tuple(prev.frames) + extra
            merged[-1] = prev._replace(frames=fr, val=_stack_val(prev.raw, fr))
            continue
        merged.append(e)
    return merged, esz

def load_events(paths):
    """合并多个 dump：按 seq 升序、按 seq 去重（重叠增量段只留一条）。
    v7.12.0: 跨文件 seq u32 回绕 —— 按首个真实事件 ts 排序文件，再用最近 2^32 对齐各文件 seq。"""
    files = []
    for idx, p in enumerate(paths):
        evs, esz = read_events(p)
        real = [e for e in evs if e.comm != "kpmfetch"]
        first_ts = real[0].ts if real else (evs[0].ts if evs else 0)
        files.append((first_ts or 0, idx, p, esz, evs))
    files.sort(key=lambda x: (x[0], x[1]))
    by_seq, dupes, strides, prev_last = {}, 0, [], None
    for _ts, _idx, p, esz, evs in files:
        strides.append((p, esz, len(evs)))
        real = [e for e in evs if e.comm != "kpmfetch"]
        shift = 0
        if prev_last is not None and real:
            k = round((prev_last - real[0].seq) / float(1 << 32))
            if k:
                shift = int(k) << 32
        out = []
        for e in evs:
            out.append(e._replace(seq=e.seq + shift) if (shift and e.comm != "kpmfetch") else e)
        reals = [e.seq for e in out if e.comm != "kpmfetch"]
        if reals:
            prev_last = max(reals) if prev_last is None else max(prev_last, max(reals))
        for e in out:
            if e.seq in by_seq:
                dupes += 1
            else:
                by_seq[e.seq] = e
    return [by_seq[k] for k in sorted(by_seq)], dupes, strides

# ---------- maps / tombstone 解析 ----------

MAPS_RE = re.compile(
    r"^\s*([0-9a-fA-F]+)\s*-\s*([0-9a-fA-F]+)\s+([-rwxps]+)\s+"
    r"([0-9a-fA-F]+)\s+\S+\s+\d+\s+(.+?)\s*$")
BT_RE = re.compile(
    r"^\s*#\d+\s+pc\s+([0-9a-fA-F]+)\s+(\S+)(?:\s+\(offset\s+0x([0-9a-fA-F]+)\))?")

class AddrMaps:
    def __init__(self, ranges=None, exact=None):
        self.ranges = sorted(ranges or [], key=lambda r: r[0])  # (start, end, fileoff, basename)
        self.exact = exact or {}                                # addr -> (basename, off)

    def resolve(self, addr):
        if not addr:
            return ""
        for start, end, fileoff, name in self.ranges:
            if start <= addr < end:
                return f"{name}+0x{(addr - start) + fileoff:x}"
        hit = self.exact.get(addr)
        if hit:
            return f"{hit[0]}+0x{hit[1]:x}"
        return ""

def parse_maps_lines(lines):
    """解析 /proc/<pid>/maps 与 tombstone 文本行（含单引号分隔符）。"""
    ranges, exact = [], {}
    for raw in lines:
        # tombstone 里的单引号既可能包路径，也可能包地址字段，统一视作分隔符
        line = raw.replace("'", " ")
        m = MAPS_RE.match(line)
        if m:
            start, end, _perm, off, name = (int(m.group(1), 16), int(m.group(2), 16),
                                             m.group(3), int(m.group(4), 16), m.group(5).strip())
            if name.startswith("[") or not name:
                continue
            ranges.append((start, end, off, posixpath.basename(name)))
            continue
        m = BT_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            name = posixpath.basename(m.group(2))
            off = int(m.group(3), 16) if m.group(3) else addr
            exact[addr] = (name, off)
    return AddrMaps(ranges, exact)

def load_maps(path):
    """解析 /proc/<pid>/maps 与 tombstone（含单引号分隔的地址/路径）。"""
    with open(path, "r", errors="replace") as f:
        return parse_maps_lines(f)

def _subst_addr(val, label, addr, sym):
    if sym:
        return val.replace(f"{label}=0x{addr:x}", f"{label}=0x{addr:x}({sym})", 1)
    return val

def resolve_events(events, maps):
    if maps is None:
        return events
    out = []
    for e in events:
        if e.typ in PC_TYPES and (e.pc or e.lr):
            ps = maps.resolve(e.pc)
            ls = maps.resolve(e.lr)
            val = _subst_addr(_subst_addr(e.val, "pc", e.pc, ps), "lr", e.lr, ls)
            e2 = e._replace(val=val, pc_sym=ps, lr_sym=ls)
            if e.typ == 41 and e.frames:
                keep = tuple(f for f in e.frames if maps.resolve(f))
                if keep and len(keep) != len(e.frames):
                    e2 = e2._replace(frames=keep, val=_stack_val(e.raw, keep))
            out.append(e2)
        elif e.typ == 41 and e.frames and maps is not None:
            keep = tuple(f for f in e.frames if maps.resolve(f))
            if keep and len(keep) != len(e.frames):
                out.append(e._replace(frames=keep, val=_stack_val(e.raw, keep)))
            else:
                out.append(e)
        else:
            out.append(e)
    return out

# ---------- 时间单位 / 跨 CPU 折叠 ----------

def detect_ts_unit(events):
    """LIFECYCLE 含 ts=cntvct 即 v6 cntvct_el0 cycles，否则旧版 jiffies。"""
    for e in events:
        if e.typ == 15 and "ts=cntvct" in (e.val or getattr(e, "path", "")):
            return "cntvct"
    return "jiffies"

def parse_t0(value):
    """--t0 支持 Unix 秒(浮点)、Unix 毫秒(>1e11) 或 ISO8601 时间戳。"""
    if value is None or value == "":
        return None
    s = str(value).strip()
    try:
        v = float(s)
        return v / 1000.0 if abs(v) >= 1e11 else v
    except ValueError:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()

class Clock:
    """把原始 ts 按自动识别的单位换算成 ns/msec，并可对齐到墙钟。"""

    def __init__(self, unit="jiffies", cntfrq=None, t0=None):
        self.unit = unit
        self.cntfrq = cntfrq
        self.t0 = t0

    @property
    def active(self):
        return self.cntfrq is not None or self.t0 is not None

    def ns(self, ts):
        if self.unit == "cntvct" and self.cntfrq:
            return ts * 1_000_000_000.0 / float(self.cntfrq)
        return ts * 1_000_000_000.0 / float(JIFFIES_HZ)

    def wall(self, ts):
        if self.t0 is None:
            return None
        return datetime.datetime.fromtimestamp(
            self.t0 + self.ns(ts) / 1_000_000_000.0,
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def label(self, ts):
        ns = self.ns(ts)
        w = self.wall(ts)
        t = f"{ns:.0f}ns({ns / 1_000_000.0:.3f}ms)"
        return (w + " " + t) if w else t

def collapse_cross_cpu(events):
    """合并相邻完全同 (type,uid,pid,comm,value) 的跨 CPU 重复事件为一条 xN。

    128B 记录头不含 cpu id；per-CPU 去重只压制同 CPU 重复，因此全局 seq
    有序 dump 中相邻同键事件来自不同 CPU（或 dedup 窗口边界）。
    """
    out = []
    for e in events:
        key = (e.typ, e.uid, e.pid, e.comm, e.val)
        occ = max(e.n, 1)
        if out and out[-1][0] == key:
            out[-1][2] += occ
            out[-1][3] += 1
        else:
            out.append([key, e, occ, 1])
    return [first._replace(n=total, collapse=cnt) for _, first, total, cnt in out]

def line(e, mark=" ", clock=None):
    ts, uid, pid, seq, typ, n, comm, val = e[:8]
    t = f" {clock.label(ts):>34s}" if clock and clock.active else ""
    c = f" [cross-cpu x{e.collapse}]" if e.collapse > 1 else ""
    c32 = " [32b]" if e.compat else ""
    return (f"{mark}{seq:6d}{t} u{uid:<6d} p{pid:<6d} "
            f"{str(T.get(typ,'TYPE%d'%typ)):11s} x{n:<4d} {comm:16s} {val}{c}{c32}")

# ---------- jsonl / summary / diff / handoff ----------

def event_json(e, clock=None):
    o = {"seq": e.seq, "ts": e.ts, "uid": e.uid, "pid": e.pid,
         "typ": e.typ, "type": T.get(e.typ, f"TYPE{e.typ}"), "n": e.n,
         "comm": e.comm, "val": e.val}
    if e.compat:
        o["compat"] = True
    if clock and clock.active:
        o["ts_unit"] = clock.unit
        o["ts_ns"] = round(clock.ns(e.ts))
        o["ts_msec"] = round(clock.ns(e.ts) / 1_000_000.0, 6)
        if clock.cntfrq and clock.unit == "cntvct":
            o["cntfrq"] = clock.cntfrq
        w = clock.wall(e.ts)
        if w: o["ts_wall"] = w
    for k in ("pc", "lr", "fp", "sp", "pc_sym", "lr_sym", "path",
              "ret", "sig", "code", "caller_tag", "orig_type", "hits",
              "frames", "stack_pid", "clone_child", "clone_parent", "clone_flags",
              "collapse"):
        v = getattr(e, k)
        if v:
            o[k] = list(v) if isinstance(v, tuple) else v
    if e.caller_tag:
        o["caller_tag_name"] = CALLER_TAGS.get(e.caller_tag, str(e.caller_tag))
    return json.dumps(o, sort_keys=True, ensure_ascii=False)

def needle_summary(events):
    """FACCESS/OPENAT/PATH_RET 的 needle 命中与 HIT/ENOENT 统计。"""
    rows, tally = {}, Counter()
    for typ in (3, 1, 30):
        sub = [e for e in events if e.typ == typ]
        nd = [e for e in sub if e.hits]
        hit = sum(1 for e in nd if (e.typ == 30 and e.ret == 0) or e.typ != 30)
        miss = sum(1 for e in nd if e.typ == 30 and e.ret == -2)
        other = len(nd) - hit - miss
        total_hit = sum(1 for e in sub if e.typ == 30 and e.ret == 0)
        total_miss = sum(1 for e in sub if e.typ == 30 and e.ret == -2)
        rows[typ] = (len(sub), len(nd), hit, miss, other, total_hit, total_miss)
        for e in sub:
            for n in (e.hits or ()):
                tally[n] += 1
    return rows, tally

def detection_items(events):
    """返回 {语义key: 首次出现的 Event}；忽略 seq/ts/uid/pid 便于前后对比。"""
    items = {}
    for e in events:
        val = e.val
        marked = any(m in val for m in DETECT_MARKERS)
        nd = e.hits or ()
        if e.typ in (1, 3, 30) and nd:
            marked = True
        if e.typ in SIGTYPES:
            marked = True
        if not marked:
            continue
        if e.typ == 30:
            st = "HIT" if e.ret == 0 else ("ENOENT" if e.ret == -2 else f"ret={e.ret}")
            key = f"PATH_RET orig={T.get(e.orig_type, str(e.orig_type))} {st} path={e.path}"
        elif e.typ in (1, 2, 3, 4, 5, 22, 24):
            key = f"{T.get(e.typ)} path={e.path}" + (f" needle={','.join(nd)}" if nd else "")
        elif e.typ in SIG_PC_TYPES:
            key = f"{T.get(e.typ)} sig={e.sig}({SIG.get(e.sig,'?')})"
            if e.pc_sym: key += f" pc={e.pc_sym}"
        elif e.typ in (12, 18):
            key = f"{T.get(e.typ)} code={e.code}"
        else:
            key = f"{T.get(e.typ)} " + (f"needle={','.join(nd)}" if nd else val[:90])
        if key not in items:
            items[key] = e
    return items

def _summary_body(events, out):
    cnt = Counter(e.typ for e in events)
    out.append(f"--- per-type counts ({len(events)} events, seq {events[0].seq if events else '-'}..{events[-1].seq if events else '-'}) ---")
    for typ in sorted(cnt):
        out.append(f"  {T.get(typ, 'TYPE%d' % typ):14s} {cnt[typ]:6d}")
    n32 = sum(1 for e in events if e.compat)
    if n32:
        out.append(f"32-bit compat events: {n32}")
    rows, tally = needle_summary(events)
    out.append("--- needle FACCESS/OPENAT/PATH_RET HIT-vs-ENOENT ---")
    for typ in (3, 1, 30):
        n, nd, hit, miss, other, th, tm = rows[typ]
        out.append(f"  {T.get(typ):8s} total={n} needle={nd} needle_HIT={hit} needle_ENOENT={miss}"
                   f" needle_other={other} all_HIT={th} all_ENOENT={tm}")
    if tally:
        out.append("  NEEDLE tally: " + ", ".join(f"{k}={v}" for k, v in sorted(tally.items())))
    sigex = [e for e in events if e.typ in SIGTYPES]
    out.append(f"--- signal / exit list ({len(sigex)}) ---")
    for e in sigex:
        out.append(f"  seq={e.seq:6d} u{e.uid} p{e.pid} {e.comm:16s} {T.get(e.typ):11s} {e.val}")
    items = detection_items(events)
    out.append(f"--- detection items ({len(items)}) ---")
    for key in sorted(items):
        e = items[key]
        out.append(f"  seq={e.seq:6d} p{e.pid} {key}")
    return items

def format_summary(events, dupes=0, strides=(), label="SUMMARY"):
    out = [f"=== {label} ({len(strides)} file(s), {dupes} seq dupes) ==="]
    _summary_body(events, out)
    return "\n".join(out)

def format_summary_diff(after, before, dupes=0, before_label="before"):
    bi, ai = detection_items(before), detection_items(after)
    added, removed = sorted(set(ai) - set(bi)), sorted(set(bi) - set(ai))
    kb = sum(1 for e in before if e.typ == 9)
    ka = sum(1 for e in after if e.typ == 9)
    if kb and not ka:
        kill_note = "YES"
    elif not kb:
        kill_note = "N/A (no KILL in before)"
    else:
        kill_note = "NO"
    out = [f"=== SUMMARY DIFF (before={before_label}, after={len(after)} events, {dupes} seq dupes) ==="]
    out.append(f"--- added detection items ({len(added)}) ---")
    for key in added:
        e = ai[key]
        out.append(f"  + {key} (seq={e.seq} p{e.pid})")
    out.append(f"--- removed detection items ({len(removed)}) ---")
    for key in removed:
        e = bi[key]
        out.append(f"  - {key} (seq={e.seq} p{e.pid})")
    out.append(f"--- KILL status ---")
    out.append(f"  before KILL={kb} after KILL={ka} KILL disappeared: {kill_note}")
    return "\n".join(out)

def format_handoff(events):
    cmds, seen = [], set()
    for e in events:
        if e.typ not in PC_TYPES or not e.pc_sym:
            continue
        m = re.match(r"^(.+)\+0x([0-9a-fA-F]+)$", e.pc_sym)
        if not m:
            continue
        lib, off = m.group(1), "0x" + m.group(2)
        pair = [f"stackplz --brk {lib}+{off}",
                f"ktrace trace {e.pid} {lib} --entry-va {off} --once"]
        for c in pair:
            if c not in seen:
                seen.add(c)
                cmds.append(c)
    return "\n".join(cmds)

# ---------- v6 反调试链报告 / 检测面指纹 ----------

def generation_tags(events):
    """pPID#gGEN 代际：CLONE_RET 继承父代际，EXECVE 递增当前 pid 代际。"""
    gen, parent, tags = defaultdict(int), {}, {}
    for e in events:
        if e.typ == 42 and e.clone_child:
            c, p = e.clone_child, e.clone_parent
            g = gen.get(p, gen.get(e.pid, 0))
            gen[c] = g
            parent[c] = p
            tags[e.seq] = f"p{e.pid}#g{gen.get(e.pid, 0)}"
        if e.typ == 5 and e.pid:
            gen[e.pid] += 1
            tags[e.seq] = f"p{e.pid}#g{gen[e.pid]}"
        tags.setdefault(e.seq, f"p{e.pid}#g{gen.get(e.pid, 0)}")
    return tags, parent, dict(gen)

def _chain_step(e, tag, clock):
    """把事件归类为反调试链上的一个语义节点，返回 (stage, text) 或 None。"""
    ts = f"{clock.label(e.ts)} " if clock and clock.active else ""
    pre = f"seq={e.seq:<5d} {tag} "
    t = T.get(e.typ, f"TYPE{e.typ}")
    if e.typ == 30:
        st = "HIT" if e.ret == 0 else ("ENOENT" if e.ret == -2 else f"ret={e.ret}")
        return "PATH_RET", (f"{pre}[PATH_RET {st}] {ts}{t}({e.orig_type}) "
                            f"orig={T.get(e.orig_type, str(e.orig_type))} path={e.path}"
                            + (f" needle={','.join(e.hits)}" if e.hits else ""))
    if e.typ == 40:
        return "CALLER", (f"{pre}[CALLER] {ts}caller={CALLER_TAGS.get(e.caller_tag, str(e.caller_tag))} "
                          f"pc=0x{e.pc:x}" + (f"({e.pc_sym})" if e.pc_sym else "")
                          + f" lr=0x{e.lr:x}" + (f"({e.lr_sym})" if e.lr_sym else "")
                          + (f" path={e.path}" if e.path else ""))
    if e.typ == 41:
        sym = f"({e.pc_sym})" if e.pc_sym else ""
        fr = ",".join(f"0x{x:x}" for x in e.frames)
        return "STACK", (f"{pre}[STACK] {ts}stack={CALLER_TAGS.get(e.caller_tag, str(e.caller_tag))} "
                         f"pid={e.stack_pid} pc=0x{e.pc:x}{sym} lr=0x{e.lr:x} "
                         f"count={len(e.frames)} frames=[{fr}]")
    if e.typ in (12, 18):
        return "EXIT_GROUP", f"{pre}[EXIT_GROUP] {ts}{t} code={e.code}"
    if e.typ in SIGTYPES:
        st = f"sig={e.sig}({SIG.get(e.sig, '?')})" if e.sig else t
        pc = f" pc=0x{e.pc:x}" + (f"({e.pc_sym})" if e.pc_sym else "") if e.pc else ""
        return "KILL_SITE", f"{pre}[KILL_SITE] {ts}{t} {st}{pc}"
    if e.typ == 42:
        kind = "thread" if (e.clone_flags & CLONE_THREAD_FLAG) else "process"
        return "CLONE_RET", (f"{pre}[CLONE_RET] {ts}child={e.clone_child} "
                             f"parent={e.clone_parent} flags=0x{e.clone_flags:x}({kind})")
    if e.typ == 5:
        return "EXECVE", f"{pre}[EXECVE] {ts}path={e.path}"
    if e.hits and e.typ in (1, 3, 4, 22, 24, 27, 28, 36):
        return "NEEDLE", (f"{pre}[NEEDLE] {ts}{t} needle={','.join(e.hits)} "
                          f"path={e.path or e.val[:60]}")
    return None

def format_report(events, clock=None):
    tags, parent, _gens = generation_tags(events)
    groups = defaultdict(list)
    for e in events:
        groups[(e.pid, tags.get(e.seq, f"p{e.pid}#g0"))].append(e)
    out = [f"=== ANTI-DEBUG CHAIN REPORT ({len(events)} events, {len(groups)} pid/thread groups) ==="]
    for (pid, tag), evs in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        comm = next((e.comm for e in evs if e.comm), "")
        uid = next((e.uid for e in evs if e.uid), 0)
        par = parent.get(pid, "-")
        steps = [(e, s) for e in evs for s in [_chain_step(e, tag, clock)] if s]
        stages, seen = [], set()
        for _, (st, _) in steps:
            if st not in seen:
                seen.add(st); stages.append(st)
        full = all(any(s in seen for s in grp) for grp in (
            ("NEEDLE", "PATH_RET"), ("CALLER", "STACK"), ("KILL_SITE",), ("EXIT_GROUP",)))
        hdr = (f"--- {tag} uid={uid} pid={pid} parent={par} comm={comm} "
               f"events={len(evs)} stages={'>'.join(stages) or '-'}")
        if full: hdr += " *** FULL CHAIN ***"
        out.append(hdr)
        if not steps:
            out.append("    (no anti-debug chain nodes)")
        for i, (e, (st, text)) in enumerate(steps):
            out.append("  " + ("" if i == 0 else "-> ") + text)
    return "\n".join(out)

def _pc_cluster_key(addr, sym):
    if sym:
        m = re.match(r"^(.+)\+0x([0-9a-fA-F]+)$", sym)
        if m:
            return f"{m.group(1)}+0x{(int(m.group(2), 16) & ~0xfff):x}"
        return sym
    return f"page:0x{addr & ~0xfff:x}"

def build_fingerprint(events, unit="jiffies", cntfrq=None):
    needle_paths = defaultdict(lambda: {"hits": 0, "misses": 0, "probes": 0, "needles": set()})
    hit_miss = Counter()
    by_needle = defaultdict(Counter)
    clusters = defaultdict(lambda: {"count": 0, "symbols": set(), "types": set(),
                                    "pids": set(), "pages": set()})
    tags, parent, gens = generation_tags(events)
    generations = defaultdict(lambda: {"events": 0, "uid": 0, "comm": "", "pid": 0})
    for e in events:
        tag = tags.get(e.seq, f"p{e.pid}#g0")
        g = generations[tag]
        g["events"] += 1
        g["pid"] = e.pid
        if e.uid: g["uid"] = e.uid
        if e.comm and not g["comm"]: g["comm"] = e.comm
        if e.typ == 30 and e.path:
            st = "HIT" if e.ret == 0 else ("ENOENT" if e.ret == -2 else "other")
            hit_miss["path_ret_" + st] += 1
            needles = e.hits or path_hits(e.path)
            rec = needle_paths[e.path]
            if needles:
                hit_miss["needle_" + st] += 1
                rec["probes"] += 1
                if st == "HIT": rec["hits"] += 1
                elif st == "ENOENT": rec["misses"] += 1
                rec["needles"].update(needles)
                for nd in needles: by_needle[nd][st] += 1
        elif e.hits and e.typ in (1, 3, 4, 22, 24, 27, 28, 36) and (e.path or e.val):
            p = e.path or e.val[:60]
            rec = needle_paths[p]
            rec["probes"] += 1
            rec["needles"].update(e.hits)
            for nd in e.hits: by_needle[nd]["probe"] += 1
        pcs = []
        if e.typ in PC_TYPES:
            pcs.append((e.pc, e.pc_sym))
            if e.lr: pcs.append((e.lr, e.lr_sym))
            if e.typ == 41:
                pcs.extend((f, "") for f in e.frames)
        for addr, sym in pcs:
            if not addr: continue
            key = _pc_cluster_key(addr, sym)
            c = clusters[key]
            c["count"] += 1
            c["types"].add(T.get(e.typ, str(e.typ)))
            c["pids"].add(e.pid)
            c["pages"].add(f"0x{addr & ~0xfff:x}")
            if sym: c["symbols"].add(sym)
            else: c["symbols"].add(f"0x{addr:x}")
    return {
        "schema": "kpmmon-fingerprint-v1",
        "ts_unit": unit,
        "cntfrq": cntfrq,
        "total_events": len(events),
        "needle_paths": {p: {"hits": r["hits"], "misses": r["misses"],
                             "probes": r["probes"], "needles": sorted(r["needles"])}
                         for p, r in sorted(needle_paths.items())},
        "hit_miss_counts": {
            "path_ret_hit": hit_miss["path_ret_HIT"],
            "path_ret_enoent": hit_miss["path_ret_ENOENT"],
            "path_ret_other": hit_miss["path_ret_other"],
            "needle_hit": hit_miss["needle_HIT"],
            "needle_enoent": hit_miss["needle_ENOENT"],
            "needle_probe": sum(v["probe"] for v in by_needle.values()),
            "by_needle": {nd: dict(sorted(v.items())) for nd, v in sorted(by_needle.items())},
        },
        "pc_clusters": [
            {"cluster": k, "count": c["count"],
             "types": sorted(c["types"]), "pids": sorted(c["pids"]),
             "pages": sorted(c["pages"]), "symbols": sorted(c["symbols"])[:16]}
            for k, c in sorted(clusters.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        ],
        "generations": dict(sorted(generations.items())),
        "clone_parent": {str(k): v for k, v in sorted(parent.items())},
    }

# ---------- CLI ----------

def parse_args(argv):
    """兼容旧位置参数，同时允许所有 --选项 出现在任意位置。"""
    maps_path, jsonl, summary = None, False, False
    before, handoff = [], False
    cntfrq, t0 = None, None
    collapse, report = False, False
    fp_out, meta_in, btf_path, uname, profile = None, None, None, None, False
    val_opts = {"--maps": "maps", "--summary-diff": "before", "--cntfrq": "cntfrq",
                "--t0": "t0", "--fingerprint-out": "fp", "--meta-in": "meta",
                "--btf": "btf", "--uname": "uname"}
    bool_opts = {"--jsonl": "jsonl", "--summary": "summary", "--handoff": "handoff",
                 "--collapse-cross-cpu": "collapse", "--report": "report",
                 "--profile": "profile"}
    pos = []
    i = 0
    while i < len(argv):
        a = argv[i]
        key, inline = None, None
        if "=" in a and a.split("=", 1)[0] in val_opts:
            key, inline = a.split("=", 1)
            i += 1
        elif a in val_opts and i + 1 < len(argv):
            key, inline = a, argv[i + 1]
            i += 2
        if key:
            dst = val_opts[key]
            if dst == "maps": maps_path = inline
            elif dst == "before": before.append(inline)
            elif dst == "cntfrq":
                try: cntfrq = int(inline)
                except ValueError:
                    print("--cntfrq 需要正整数 Hz", file=sys.stderr); raise SystemExit(2)
                if cntfrq <= 0:
                    print("--cntfrq 需要正整数 Hz", file=sys.stderr); raise SystemExit(2)
            elif dst == "t0": t0 = inline
            elif dst == "fp": fp_out = inline
            elif dst == "meta": meta_in = inline
            elif dst == "btf": btf_path = inline
            elif dst == "uname": uname = inline
            continue
        if a in bool_opts:
            dst = bool_opts[a]
            if dst == "jsonl": jsonl = True
            elif dst == "summary": summary = True
            elif dst == "handoff": handoff = True
            elif dst == "collapse": collapse = True
            elif dst == "report": report = True
            elif dst == "profile": profile = True
            i += 1; continue
        if a in ("-h", "--help"):
            print(__doc__); raise SystemExit(0)
        pos.append(a); i += 1
    if not pos:
        print(__doc__); raise SystemExit(0)
    # 前置的若干个输入文件（.bin 或真实存在的文件），之后才是旧式位置参数
    files = []
    if pos[0] not in MODES:
        files.append(pos[0])
        rest = pos[1:]
        while rest and (os.path.isfile(rest[0]) or rest[0].endswith(".bin")):
            files.append(rest[0]); rest = rest[1:]
    else:
        rest = pos
    mode = rest[0] if rest and rest[0] in MODES else ("all" if len(files) > 1 else "sig")
    rem = rest[1:] if rest and rest[0] in MODES else rest
    uidf = int(rem[0]) if len(rem) > 0 and rem[0] else None
    count = int(rem[1]) if len(rem) > 1 and rem[1] else 30
    target = rem[2] if len(rem) > 2 and rem[2] else None
    return (files, mode, uidf, count, target, maps_path, jsonl, summary, before, handoff,
            cntfrq, t0, collapse, report, fp_out, meta_in, btf_path, uname, profile)

def format_profile(events, btf=None, btf_label=""):
    """KernelTrace 风格的离线行为剖面：进程/类型/路径/反调试链 + BTF 分布。"""
    from collections import Counter
    out = []
    out.append("=== KPMMON PROFILE ===")
    out.append(f"events={len(events)} uids={len(set(e.uid for e in events))} "
               f"pids={len(set(e.pid for e in events))} comms={len(set(e.comm for e in events))}")
    if btf:
        out.append(f"BTF={btf_label} structs={len(btf.structs)} enums={len(btf._enum_consts)}")
    tc = Counter(T.get(e.typ, str(e.typ)) for e in events)
    out.append("-- syscall histogram --")
    for k, v in tc.most_common(25):
        out.append(f"  {k:16s} {v}")
    pc = Counter((e.uid, e.pid) for e in events)
    by_proc = {}
    for e in events:
        by_proc.setdefault((e.uid, e.pid), []).append(e)
    out.append("-- top processes --")
    for (uid, pid), v in pc.most_common(15):
        evs = by_proc[(uid, pid)]
        comms = Counter(e.comm for e in evs)
        top = Counter(T.get(e.typ, str(e.typ)) for e in evs)
        out.append(f"  uid={uid} pid={pid} comm={comms.most_common(1)[0][0]!r}(+{len(comms)-1} threads) "
                   f"n={v} top={','.join(f'{k}:{n}' for k,n in top.most_common(5))}")
    paths = Counter()
    for e in events:
        if e.typ in PATHTYPES and e.path:
            paths[e.path] += 1
        elif e.typ == 30 and e.path:
            paths[e.path] += 1
    out.append("-- top paths --")
    for k, v in paths.most_common(20):
        out.append(f"  {v:5d} {k}")
    rf = [e for e in events if e.typ == 55]
    if rf:
        rmeta = {}
        for e in events:
            if e.typ == 67 and len(e.raw) >= 9:
                try:
                    fdm = struct.unpack_from("<i", e.raw)[0]
                    sidm = struct.unpack_from("<I", e.raw, 4)[0]
                except struct.error:
                    continue
                rmeta[(e.pid, fdm, sidm)] = e.raw[8:].rstrip(b"\0").decode(errors="replace")
        agg = {}
        for e in rf:
            try:
                fd_, ln_ = struct.unpack_from("<ii", e.raw)
                _off = struct.unpack_from("<Q", e.raw, 8)[0]
                flags = struct.unpack_from("<I", e.raw, 20)[0]
            except struct.error:
                continue
            sid = flags & 0x7FFFFFFF
            k = (e.uid, e.pid, fd_, sid)
            a = agg.setdefault(k, [0, 0, False, e.comm])
            if flags & 0x80000000:
                a[2] = True
            else:
                a[0] += 1
                a[1] += ln_
        out.append("-- full content streams (READ_FULL) --")
        for (uid, pid, fd, sid), (n_, b_, cap_, comm_) in sorted(
                agg.items(), key=lambda kv: -kv[1][1])[:20]:
            sp = rmeta.get((pid, fd, sid), "")
            out.append(f"  uid={uid} pid={pid} comm={comm_!r} fd={fd} stream={sid} "
                       f"chunks={n_} bytes={b_}" + (" [CAP]" if cap_ else "") +
                       (f" path={sp}" if sp else ""))
    sig_types = {8, 32, 33, 37, 38, 39, 43, 44} | SIGTYPES
    anti_paths = ("/proc/self/status", "/proc/self/maps", "/proc/self/task",
                  "/proc/self/mountinfo", "/proc/self/pagemap", "/proc/net/tcp")
    out.append("-- anti-debug chain (per uid/pid) --")
    keys = sorted(set((e.uid, e.pid) for e in events if e.typ in sig_types or
                      any(p in (e.path or "") for p in anti_paths)))
    for uid, pid in keys[:20]:
        evs = [e for e in events if e.uid == uid and e.pid == pid and
               (e.typ in sig_types or any(p in (e.path or "") for p in anti_paths))]
        if not evs:
            continue
        comm = evs[0].comm
        out.append(f"  [{comm} uid={uid} pid={pid}]")
        for e in evs[:24]:
            p = f" path={e.path}" if e.path else ""
            v = decode_value(e.typ, e.raw)
            out.append(f"    seq={e.seq} {T.get(e.typ, e.typ)} {v[:120]}{p}")
    if btf:
        fam = Counter()
        for e in events:
            if e.typ == 19 and len(e.raw) >= 2:
                f = struct.unpack_from("<H", e.raw)[0]
                fam[_BTF_AF.get(f, f"AF_{f}")] += 1
            elif e.typ == 6 and len(e.raw) >= 12:
                d0, t0_, p0 = struct.unpack_from("<III", e.raw)
                tn = btf.enum_name(t0_ & 0xFFFF, "SOCK_") or f"SOCK_{t0_ & 0xFFFF}"
                fl = [s for bit, s in ((0x80000, "SOCK_CLOEXEC"), (0x800, "SOCK_NONBLOCK")) if t0_ & bit]
                if fl: tn += "|" + "|".join(fl)
                pn = btf.enum_name(p0, "IPPROTO_") or f"IPPROTO_{p0}"
                fam[f"socket:{_BTF_AF.get(d0, d0)}|{tn}|{pn}"] += 1
        out.append("-- BTF-typed socket distribution --")
        for k, v in fam.most_common(15):
            out.append(f"  {v:5d} {k}")
    return "\n".join(out)


def main():
    (files, mode, uidf, count, target,
     maps_path, jsonl, summary, before, handoff,
     cntfrq, t0, collapse, report, fp_out, meta_in,
     btf_path, uname, profile) = parse_args(sys.argv[1:])
    if btf_path:
        configure_btf(btf_path, uname=uname)
    meta, maps_text = {}, None
    if meta_in:
        with open(meta_in, "r", errors="replace") as f:
            meta = json.load(f)
        if maps_path is None: maps_path = meta.get("maps_path") or meta.get("maps")
        maps_text = meta.get("maps_text") or meta.get("maps")
        if cntfrq is None: cntfrq = meta.get("cntfrq")
        if t0 is None: t0 = meta.get("t0") or meta.get("t0_epoch")
    if maps_path and os.path.isfile(maps_path):
        maps = load_maps(maps_path)
    elif isinstance(maps_text, str) and maps_text.strip():
        maps = parse_maps_lines(maps_text.splitlines())
    else:
        maps = None
    events, dupes, strides = load_events(files)
    events = resolve_events(events, maps)
    if uidf is not None:
        events = [e for e in events if e.uid == uidf]
    if collapse:
        events = collapse_cross_cpu(events)
    unit = detect_ts_unit(events)
    if cntfrq is not None and (unit == "cntvct" or
                               (events and max(e.ts for e in events) >= 100_000_000)):
        unit = "cntvct"   # 显式 Hz + 周期量级 ts（无 LIFECYCLE 的片段也正确换算）
    elif unit == "jiffies" and meta.get("ts_unit") == "cntvct":
        unit = "cntvct"  # meta.json（F11 归档）可补全未含 LIFECYCLE 的片段
    clock = Clock(unit, cntfrq=cntfrq, t0=parse_t0(t0)) if (cntfrq is not None or t0 is not None) else None

    if report or fp_out:
        if report:
            print(format_report(events, clock))
        if fp_out:
            fp = build_fingerprint(events, unit, clock.cntfrq if clock else None)
            with open(fp_out, "w") as f:
                json.dump(fp, f, sort_keys=True, indent=2, ensure_ascii=False)
                f.write("\n")
            if not report:
                print(f"fingerprint written: {fp_out}", file=sys.stderr)
        return
    if handoff:
        print(format_handoff(events))
        return
    if profile:
        print(format_profile(events, _BTF, _BTF_LABEL))
        return
    if before:
        be, _, _ = load_events(before)
        print(format_summary_diff(events, resolve_events(be, maps), dupes, ",".join(before)))
        return
    if summary:
        print(format_summary(events, dupes, strides))
        return
    if jsonl:
        for e in events:
            print(event_json(e, clock))
        return

    if mode == "trace":
        if target and target.lower().startswith("seq="):
            want = int(target[4:])
            crash = [k for k,e in enumerate(events) if e[3] == want]
        elif target:
            q = target.lower()
            crash = [k for k,e in enumerate(events)
                     if q == T.get(e[4],"").lower()
                     or q in e[7].lower() or q in e[6].lower()]
        else:
            crash = [k for k,e in enumerate(events) if e[4] in SIGTYPES]
        if not crash:
            print(f"没有匹配的目标事件: {target or '退出/信号'}，显示最后 {min(count,len(events))} 条：")
            for e in events[-count:]: print(line(e))
            return
        for k in crash:
            c = events[k]
            print("=" * 100)
            print("目标节点:", line(c, ">", clock))
            print(f"--- 前 {min(count,k)} 个节点（* = 同 pid） ---")
            for e in events[max(0, k-count):k]:
                print(line(e, "*" if e[2] == c[2] else " ", clock))
        return

    if mode == "proc":
        # 内容级侦察：PROC_READ 按 (pid,fd,path) 拼串 + needle 标注；
        # DIRENT 列线程/目录名；PTRACE_RET 单独列出 TRACEME 反调试。
        streams = defaultdict(list)
        dirents, ptraces = [], []
        for ts, uid, pid, seq, typ, n, comm, val in (e[:8] for e in events):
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
        # 按 (pid,fd,stream) 把采样块按偏移/seq 顺序拼成字节流，再按可打印串切分。
        # type 55 (READ_FULL) 用 off 排序并可用 KPMMON_READ_OUT 导出原始字节；
        # 路径来自 READ(type23)/CLOSE(type17) 事件，bit31 标记流被 fullcap 截断。
        fdpath = {}
        for e in events:
            if e.typ == 23 and len(e.raw) >= 9:
                fd_ = struct.unpack_from("<i", e.raw)[0]
                p_ = e.raw[8:].rstrip(b"\0").decode(errors="replace")
                if p_: fdpath[(e.pid, fd_)] = p_
            elif e.typ == 17 and len(e.raw) >= 5:
                fd_ = struct.unpack_from("<i", e.raw)[0]
                p_ = e.raw[4:].rstrip(b"\0").decode(errors="replace")
                if p_: fdpath[(e.pid, fd_)] = p_
        stream_path = {}
        for e in events:
            if e.typ == 67 and len(e.raw) >= 9:
                fd_ = struct.unpack_from("<i", e.raw)[0]
                sid_ = struct.unpack_from("<I", e.raw, 4)[0]
                p_ = e.raw[8:].rstrip(b"\0").decode(errors="replace")
                if p_: stream_path[(e.pid, fd_, sid_)] = p_
        groups = defaultdict(list)
        caps = {}
        for e in events:
            typ = e.typ
            if typ == 55:
                try:
                    fd_, ln_ = struct.unpack_from("<ii", e.raw)
                    off_ = struct.unpack_from("<Q", e.raw, 8)[0]
                    _chunk, flags = struct.unpack_from("<II", e.raw, 16)
                    sid_ = flags & 0x7FFFFFFF
                    key = (e.pid, fd_, sid_)
                    if flags & 0x80000000:
                        caps[key] = off_
                        continue
                    data = e.raw[24:24 + ln_] if 0 < ln_ <= 64 else b""
                    groups[key].append((off_, e.seq, data))
                except struct.error:
                    continue
                continue
            if typ not in (25, 26):
                continue
            val = e.val
            try:
                fd_ = int(val.split("fd=")[1].split()[0])
                hx = val.split("hex=")[1].split()[0]
                groups[(e.pid, fd_)].append((e.seq, e.seq, bytes.fromhex(hx)))
            except (IndexError, ValueError):
                continue
        outdir = os.environ.get("KPMMON_READ_OUT")
        if outdir:
            os.makedirs(outdir, exist_ok=True)
        for key, chunks in sorted(groups.items()):
            pid, fd = key[0], key[1]
            sid = key[2] if len(key) > 2 else 0
            chunks.sort(key=lambda c: (c[0], c[1]))
            gaps = []
            prev_end = None
            for off, _sq, data in chunks:
                if prev_end is not None and off != prev_end:
                    gaps.append((prev_end, off))
                prev_end = off + len(data)
            blob = b"".join(c for _, _, c in chunks)
            digest = hashlib.sha256(blob).hexdigest()
            runs, cur = [], bytearray()
            for ch in blob:
                if 32 <= ch < 127:
                    cur.append(ch)
                else:
                    if len(cur) >= 4: runs.append(cur.decode(errors="replace"))
                    cur = bytearray()
            if len(cur) >= 4: runs.append(cur.decode(errors="replace"))
            path = stream_path.get(key) or fdpath.get((pid, fd), "?")
            print(f"=== pid={pid} fd={fd} stream={sid} path={path} chunks={len(chunks)} "
                  f"bytes={len(blob)} sha256={digest[:16]} ===")
            for a, b in gaps:
                print(f"  [GAP off {a}..{b}]")
            if key in caps:
                print(f"  [TRUNCATED] fullcap reached at off={caps[key]}")
            if outdir:
                opath = os.path.join(outdir, f"{pid}_{fd}_{sid}.bin")
                with open(opath, "wb") as f:
                    f.write(blob)
                print(f"  raw -> {opath}")
            for s in runs:
                print("  " + s)
        if not groups:
            print("没有 READ_SAMPLE/MAPS_SAMPLE/READ_FULL 事件——确认采样版已加载并复现了扫描")
        return

    for e in events:
        if mode == "sig" and e[4] not in SIGTYPES: continue
        if mode == "path" and e[4] not in PATHTYPES and e[4] not in (6,17,19,23,25,26,27,28,29,30,31,32,33,34,35,36,37,38,41,42,43,44,45,46,47,48,49,50,51,52,53,54,68): continue
        print(line(e, clock=clock))

if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
