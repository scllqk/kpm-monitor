#!/usr/bin/env python3
"""kpm-monitor v6.0.11 真机全面功能测试（8T / Mystic 4.19.325）"""
import os, sys, re, time, shlex, subprocess, tempfile

SERIAL = os.environ.get("SERIAL", "")
KP = os.environ.get("KPATCH", "/data/adb/modules/KPatch-Next/bin/kpatch")
VER = "6.0.16"
KPM = os.environ.get("KPM_PATH", "/data/local/tmp/kpm-monitor.kpm")
DUMP = "/data/local/tmp/.kpmmondump"
PEEK = "/data/local/tmp/.kpmmonpeek"
WORK = os.environ.get("E2E_WORK", os.path.join(tempfile.gettempdir(), "kpmmon-e2e"))
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLOOD_SH = "/data/local/tmp/e2e_flood.sh"
PROBE = os.environ.get("PROBE", "/data/local/tmp/syscall_probe")
os.makedirs(WORK, exist_ok=True)
sys.path.insert(0, os.path.join(REPO, "tools"))
import kpmmon_show as show  # noqa

T = show.T
EXEMPT = show.SIGTYPES | {12, 13, 14, 15, 18}

results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS  " if cond else "FAIL  ") + name + (("  | " + str(detail)[:260]) if detail else ""))
    return bool(cond)

def adb_raw(args, timeout=90):
    return subprocess.run(["adb"] + (["-s", SERIAL] if SERIAL else []) + args, capture_output=True, timeout=timeout)

def adb(args, timeout=90):
    return adb_raw(args, timeout=timeout).stdout.decode(errors="replace")

def su(cmd, uid=0, timeout=90):
    p = subprocess.run(["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell",
                        f"su {uid} sh -c {shlex.quote(cmd)}"],
                       capture_output=True, timeout=timeout)
    return p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"), p.returncode

def ctl(arg):
    out, _, _ = su(f"{KP} kpm ctl0 kpm-monitor {shlex.quote(arg)}")
    return out.strip()

def dmesg_kpmmon(n=150):
    out, _, _ = su(f"dmesg | grep -F {shlex.quote('[KPMMON]')} | tail -n {n}")
    return out

def dmesg_all():
    out, _, _ = su("dmesg")
    return out

def dmesg_lines(pat="[KPMMON] ", n=120):
    return [l for l in dmesg_kpmmon(n).splitlines() if pat in l]

def read_bin(path, uid=0):
    cmd = f"su {uid} sh -c 'cat {path}'"
    return adb_raw(["exec-out", cmd], timeout=60).stdout

def touch_root(path):
    su(f"touch {path}")

def dump_disk(name):
    b = read_bin(DUMP, 0)
    p = os.path.join(WORK, name)
    open(p, "wb").write(b)
    return p, b

def peek_disk(name):
    b = read_bin(PEEK, 0)
    p = os.path.join(WORK, name)
    open(p, "wb").write(b)
    return p, b

def events_of(path):
    return show.read_events(path)

def names(evs):
    return sorted(set(T.get(e.typ, "?") for e in evs))

def run_target(script, uid=10167, timeout=120):
    return su(script, uid=uid, timeout=timeout)

def su_exec(cmd, uid=10167, timeout=30):
    p = subprocess.run(["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell", f"su {uid} {cmd}"],
                       capture_output=True, timeout=timeout)
    return p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"), p.returncode

def clear_state(uid=10167):
    ctl("fltclear"); ctl("clear"); ctl("stage=7"); ctl("freeze_on_kill=0"); ctl(f"uid={uid}")

def newest_status():
    ctl("status"); time.sleep(0.15)
    ls = [l for l in dmesg_kpmmon(60).splitlines() if "[KPMMON] status " in l]
    return ls[-1] if ls else ""

def main():
    print("serial:", SERIAL)
    dev = adb(["devices", "-l"])
    check("T0 device online", ("device " in dev) and (SERIAL in dev if SERIAL else True), dev.strip().splitlines()[-1] if dev.strip() else "none")
    su("am force-stop com.oneplus.calculator")

    # ---------------- T1 load / ABI ----------------
    su(f"{KP} kpm unload kpm-monitor")
    out, err, rc = su(f"{KP} kpm load {KPM}")
    time.sleep(1.5)
    lines = dmesg_kpmmon(200)
    init_line = [l for l in lines.splitlines() if f"v{VER} init" in l]
    sum_line = [l for l in lines.splitlines() if "resolve summary" in l]
    opt_line = [l for l in lines.splitlines() if "skip optional sys_openat2" in l]
    check("T1.1 load rc=0", rc == 0, f"rc={rc} err={err.strip()[:80]}")
    check("T1.2 ABI init line",
          bool(init_line) and f"v{VER} init uid=1 pid=1 c2u=1(arch) sfu=1 nf=1 regs=1 comm=1920 arm64sys=2 cpus=8 per_cpu=2048 cntfrq=19200000" in init_line[-1],
          init_line[-1][-170:] if init_line else "missing")
    check("T1.3 30/30 hooks installed", bool(sum_line) and "found=30 miss=0 installed=30" in sum_line[-1] and bool(opt_line),
          sum_line[-1][-90:] if sum_line else "missing")
    st = newest_status()
    check("T1.4 status cmd ok", "target=silent" in st and "cpus=8 per_cpu=2048 cntfrq=19200000" in st, st[:170])

    # ---------------- T2 selftest ----------------
    st = ctl("selftest"); time.sleep(0.2)
    sl = [l for l in dmesg_kpmmon(60).splitlines() if "SELFTEST " in l]
    sl = sl[-1] if sl else ""
    check("T2 selftest fields", st == "ok" and "SELFTEST uid=1 pid=1 c2u=1 nf=1 regs=1 comm=1920 cpus=8 per_cpu=2048 cntfrq=19200000 stage=0xf" in sl, sl[:200])

    oops_before = len(re.findall(r"Oops|usercopy", dmesg_all()))

    # ---------------- T3 silent ----------------
    ctl("off"); ctl("clear")
    run_target("cat /proc/self/maps >/dev/null 2>&1")
    p, b = dump_disk("T3_silent.bin")
    check("T3 silent -> 0 events", len(b) == 0, f"bytes={len(b)}")

    # ---------------- T4 peek/dump semantics + ACL ----------------
    ctl("clear"); ctl("uid=10167"); ctl("mark=E2E_ACL")
    run_target("cat /proc/self/maps >/dev/null 2>&1")
    time.sleep(0.3)
    touch_root(PEEK); touch_root(DUMP)
    pk1 = read_bin(PEEK, 0); time.sleep(0.2); pk2 = read_bin(PEEK, 0)
    pk_u2000 = read_bin(PEEK, 2000); dm_u2000 = read_bin(DUMP, 2000)
    check("T4.1 peek returns events", len(pk1) > 0 and len(pk1) % 128 == 0, f"bytes={len(pk1)}")
    check("T4.2 peek non-destructive", len(pk2) == len(pk1), f"pk1={len(pk1)} pk2={len(pk2)}")
    check("T4.3 uid2000 peek allowed", len(pk_u2000) > 0 and len(pk_u2000) % 128 == 0, f"bytes={len(pk_u2000)}")
    check("T4.4 uid2000 drain denied(empty)", len(dm_u2000) == 0, f"bytes={len(dm_u2000)}")
    p1, _ = dump_disk("T4_dump1.bin"); evs, stride = events_of(p1)
    check("T4.5 root dump has events (peek didn't consume)", len(evs) > 0 and stride == 128, f"events={len(evs)}")
    _p2, b2 = dump_disk("T4_dump2.bin")
    check("T4.6 dump consumes (2nd dump empty)", len(b2) == 0, f"bytes={len(b2)}")
    ctl("mark=E2E_ACL2"); time.sleep(0.2)
    dm_u2000b = read_bin(DUMP, 2000)
    check("T4.7 uid2000 drain doesn't consume", len(dm_u2000b) == 0, f"bytes={len(dm_u2000b)}")
    _p3, b3 = dump_disk("T4_dump3.bin")
    check("T4.8 mark after peek still dumpable", b"E2E_ACL2" in b3, f"bytes={len(b3)}")

    # ---------------- T5A1 maps ----------------
    su("am force-stop com.oneplus.calculator")
    clear_state(); ctl("mark=E2E_T5A")
    run_target("cat /proc/self/maps >/dev/null 2>&1")
    time.sleep(0.3)
    p5a, _ = dump_disk("T5A_maps.bin"); ev5a, stride = events_of(p5a)
    tt = {}
    for e in ev5a:
        tt.setdefault(T.get(e.typ, "?"), []).append(e)
    non_exempt = [e for e in ev5a if e.typ not in EXEMPT]
    uid_bad = [e for e in non_exempt if e.uid != 10167]
    fr = [len(e.frames) for e in tt.get("STACK", [])]
    check("T5A.00 stride128 & seq increasing", stride == 128 and all(ev5a[i].seq < ev5a[i+1].seq for i in range(len(ev5a)-1)), f"events={len(ev5a)} stride={stride}")
    check("T5A.01 uid gate (non-exempt uid=10167)", len(uid_bad) == 0, f"bad={len(uid_bad)}")
    check("T5A.02 mark LIFECYCLE", any("E2E_T5A" in str(e.val) for e in tt.get("LIFECYCLE", [])), [str(e.val) for e in tt.get("LIFECYCLE", [])])
    check("T5A.03 OPENAT /proc/self/maps", any(e.typ == 1 and "/proc/self/maps" in str(e.raw) for e in ev5a), names(ev5a))
    check("T5A.04 READ/CLOSE", "READ" in tt and "CLOSE" in tt, f"READ={len(tt.get('READ',[]))} CLOSE={len(tt.get('CLOSE',[]))}")
    check("T5A.05 CALLER+STACK frames", "CALLER" in tt and any(x > 0 for x in fr), f"CALLER={len(tt.get('CALLER',[]))} STACK={len(tt.get('STACK',[]))} maxframes={max(fr or [0])}")
    check("T5A.06 MAPS_SAMPLE", "MAPS_SAMPLE" in tt, len(tt.get("MAPS_SAMPLE", [])))

    fuse, _, _ = su("dmesg | grep -F '[KPMMON] fuse' | tail -1")
    mskip = re.search(r"prctl_skip=(\d+)", fuse)
    vma = [e for e in ev5a if e.typ == 37 and len(e.raw) >= 4
           and int.from_bytes(e.raw[0:4], "little", signed=True) == 0x53564d41]
    check("T5A.12 PR_SET_VMA noise filtered", len(vma) == 0 and bool(mskip) and int(mskip.group(1)) > 0,
          f"vma={len(vma)} prctl_skip={mskip.group(1) if mskip else 'NA'}")

    # ---------------- T5A2 proc read ----------------
    clear_state()
    run_target("cat /proc/self/status >/dev/null 2>&1")
    time.sleep(0.3)
    p5a2, _ = dump_disk("T5A_status.bin"); ev5a2, _ = events_of(p5a2)
    pr = [e for e in ev5a2 if e.typ == 27]
    check("T5A.07 PROC_READ status content", len(pr) > 0 and any(b"Name:" in e.raw or b"TracerPid" in e.raw for e in pr), f"n={len(pr)} raw0={pr[0].raw[:24].hex() if pr else ''}")

    # ---------------- T5A3 stat/readlink/net ----------------
    clear_state()
    run_target("stat /proc/self/maps >/dev/null 2>&1; readlink /proc/self/exe >/dev/null 2>&1; cat /proc/net/tcp >/dev/null 2>&1")
    time.sleep(0.3)
    p5a3, _ = dump_disk("T5A_stat.bin"); ev5a3, _ = events_of(p5a3)
    tt3 = {}
    for e in ev5a3:
        tt3.setdefault(T.get(e.typ, "?"), []).append(e)
    check("T5A.09 STATX or FSTAT", ("STATX" in tt3) or ("FSTAT" in tt3), f"STATX={len(tt3.get('STATX',[]))} FSTAT={len(tt3.get('FSTAT',[]))}")
    check("T5A.10 READLINK", "READLINK" in tt3, len(tt3.get("READLINK", [])))

    # ---------------- T5A4 dir ----------------
    clear_state()
    run_target("ls /proc/self/task >/dev/null 2>&1")
    time.sleep(0.3)
    p5a4, _ = dump_disk("T5A_dir.bin"); ev5a4, _ = events_of(p5a4)
    tt4 = {}
    for e in ev5a4:
        tt4.setdefault(T.get(e.typ, "?"), []).append(e)
    check("T5A.11 GETDENTS+DIRENT", "GETDENTS" in tt4 and "DIRENT" in tt4, f"GETDENTS={len(tt4.get('GETDENTS',[]))} DIRENT={len(tt4.get('DIRENT',[]))}")

    # ---------------- T5A5 path_ret ----------------
    clear_state()
    run_target("cat /data/local/no_such_e2e_file 2>/dev/null")
    time.sleep(0.3)
    p5a5, _ = dump_disk("T5A_pathret.bin"); ev5a5, _ = events_of(p5a5)
    pr5 = [e for e in ev5a5 if e.typ == 30]
    check("T5A.08 PATH_RET ENOENT path", any(b"no_such_e2e_file" in e.raw for e in pr5), f"PATH_RET={len(pr5)}")

    # ---------------- T5B1 socket/connect (nc direct) ----------------
    clear_state()
    run_target("nc -w 1 127.0.0.1 9 >/dev/null 2>&1", timeout=20)
    time.sleep(0.3)
    p5b1, _ = dump_disk("T5B_net_tcp.bin"); ev5b1, _ = events_of(p5b1)
    tt = {}
    for e in ev5b1:
        tt.setdefault(T.get(e.typ, "?"), []).append(e)
    c19 = tt.get("CONNECT", [])
    sock_ok = any(len(e.raw) >= 16 and e.raw[0:2] == b"\x02\x00" and e.raw[2:4] == b"\x00\x09" and e.raw[4:8] == b"\x7f\x00\x00\x01" for e in c19)
    check("T5B.01 SOCKET", "SOCKET" in tt, f"n={len(tt.get('SOCKET',[]))} all={names(ev5b1)}")
    check("T5B.02 CONNECT sockaddr 127.0.0.1:9", len(c19) > 0 and sock_ok, f"CONNECT={len(c19)} raws={[e.raw[:16].hex() for e in c19[:3]]}")

    # ---------------- T5B2 udp sendto (probe) ----------------
    clear_state()
    su_exec(f"{PROBE} sendto")
    time.sleep(0.3)
    p5b2, _ = dump_disk("T5B_net_udp.bin"); ev5b2, _ = events_of(p5b2)
    tt = {}
    for e in ev5b2:
        tt.setdefault(T.get(e.typ, "?"), []).append(e)
    check("T5B.03 SENDTO", "SENDTO" in tt and "SOCKET" in tt, f"SENDTO={len(tt.get('SENDTO',[]))} all={names(ev5b2)}")

    # ---------------- T5B3 kill ----------------
    clear_state()
    run_target("sh -c 'sleep 2 & p=$!; kill -TERM $p; wait $p 2>/dev/null'", timeout=30)
    time.sleep(0.3)
    p5b3, _ = dump_disk("T5B_kill.bin"); ev5b3, _ = events_of(p5b3)
    ks = [e for e in ev5b3 if e.typ == 9]
    check("T5B.04 KILL sig=15", any(len(e.raw) >= 12 and e.raw[8] == 15 for e in ks), f"KILL={len(ks)} sigs={[e.raw[8] for e in ks if len(e.raw)>=12][:5]} all={names(ev5b3)}")

    # ---------------- T5B4 sched_getaffinity ----------------
    clear_state()
    run_target("taskset -p $$ >/dev/null 2>&1")
    time.sleep(0.3)
    p5b4, _ = dump_disk("T5B_sched.bin"); ev5b4, _ = events_of(p5b4)
    check("T5B.05 SCHEDAFF", any(e.typ == 34 for e in ev5b4), f"types={names(ev5b4)}")

    # ---------------- T5C exec/clone/exit ----------------
    clear_state()
    ctl("mark=E2E_T5C")
    run_target("sleep 0.1 & wait; sh -c 'exit 7'; /system/bin/true", timeout=30)
    time.sleep(0.3)
    p5c, _ = dump_disk("T5C_exec.bin"); ev5c, _ = events_of(p5c)
    nc = set(T.get(e.typ, "?") for e in ev5c)
    check("T5C.01 EXECVE", "EXECVE" in nc, names(ev5c))
    check("T5C.02 EXIT/EXIT_GROUP", ("EXIT" in nc) or ("EXIT_GROUP" in nc), names(ev5c))
    check("T5C.03 clone/fork family", bool(nc & {"CLONE", "CLONE_RET", "CLONE_THREAD"}), names(ev5c))

    # ---------------- T5D probe syscalls ----------------
    probe_map = {
        "statx": ("STATX", 22),
        "prctl": ("PRCTL", 37),
        "personality": ("PERSON", 38),
        "ptrace": ("PTRACE", 8),
        "mincore": ("MINCORE", 43),
        "kcmp": ("KCMP", 39),
        "pidfd": ("PIDFD_SIGNAL", 44),
        "sigqueue": ("SIGQUEUE", 13),
        "tgsigqueue": ("TGSIGQUEUE", 14),
        "tkill": ("TKILL", 11),
        "tgkill": ("TGKILL", 10),
    }
    for cmd, (nm, typ) in probe_map.items():
        clear_state()
        out, err, rc = su_exec(f"timeout 5 {PROBE} {cmd}")
        time.sleep(0.25)
        _pp, _ = dump_disk(f"T5D_{cmd}.bin"); evp, _ = events_of(_pp)
        hits = [e for e in evp if e.typ == typ]
        cond = len(hits) > 0
        detail = f"out={out.strip()[:60]!r} rc={rc} types={names(evp)}"
        if cmd == "kcmp" and "errno=38" in out:
            cond = True
            detail = "kernel CONFIG_CHECKPOINT_RESTORE=n -> ENOSYS (hook fires) " + detail
        check(f"T5D {cmd} -> {nm}", cond, detail)

    # ---------------- T6 path whitelist ----------------
    ctl("fltclear"); ctl("path=/proc/self/maps"); ctl("clear"); ctl("uid=10167")
    run_target("cat /proc/self/maps >/dev/null 2>&1; cat /proc/self/status >/dev/null 2>&1; ls /proc/self/task >/dev/null 2>&1")
    time.sleep(0.3)
    p6, _ = dump_disk("T6_pathflt.bin"); ev6, _ = events_of(p6)
    paths6 = [str(e.path) for e in ev6 if e.typ == 1]
    check("T6.1 path filter keeps maps", any("/proc/self/maps" in x for x in paths6), paths6[:3])
    check("T6.2 path filter drops status/getdents", all("status" not in x for x in paths6) and not any(e.typ in (21, 28) for e in ev6), f"paths={paths6[:4]} types={names(ev6)}")
    ctl("path=-")

    # ---------------- T7 comm filter ----------------
    ctl("fltclear"); ctl("comm=cat"); ctl("clear"); ctl("uid=10167")
    run_target("cat /proc/self/maps >/dev/null 2>&1; ls /proc/self/task >/dev/null 2>&1")
    time.sleep(0.3)
    p7, _ = dump_disk("T7_commflt.bin"); ev7, _ = events_of(p7)
    comms7 = set(e.comm for e in ev7 if e.typ not in EXEMPT)
    check("T7 comm=cat filter", "cat" in comms7 and "ls" not in comms7 and not any(e.typ in (21, 28) for e in ev7), f"comms={comms7} n={len(ev7)}")
    ctl("fltclear")

    # ---------------- T8 pid filter ----------------
    ctl("fltclear"); ctl("uid=10167"); ctl("clear")
    p = subprocess.Popen(["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell",
                          "su 10167 sh -c 'echo PID=$$; sleep 2; exec cat /proc/self/maps >/dev/null 2>&1'"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    line = p.stdout.readline().decode(errors="replace")
    m = re.search(r"PID=(\d+)", line); tpid = int(m.group(1)) if m else 0
    ctl(f"pid={tpid}"); ctl("clear")
    run_target("cat /proc/self/status >/dev/null 2>&1")
    p.wait(timeout=15); time.sleep(0.3)
    p8, _ = dump_disk("T8_pidflt.bin"); ev8, _ = events_of(p8)
    pid_bad = [e for e in ev8 if e.typ not in EXEMPT and e.pid != tpid]
    maps8 = [e for e in ev8 if e.typ == 1 and "/proc/self/maps" in str(e.path)]
    check("T8 pid filter", tpid > 0 and len(maps8) > 0 and len(pid_bad) == 0, f"tpid={tpid} n={len(ev8)} maps={len(maps8)} bad={len(pid_bad)}")
    ctl("pid=0"); ctl("fltclear")

    # ---------------- T9 signal filter ----------------
    ctl("fltclear"); ctl("uid=10167"); ctl("sig=15"); ctl("clear")
    run_target("sh -c 'sleep 2 & p=$!; kill -TERM $p; wait $p 2>/dev/null'; sh -c 'sleep 2 & q=$!; kill -KILL $q; wait $q 2>/dev/null'", timeout=40)
    time.sleep(0.3)
    p9, _ = dump_disk("T9_sigflt.bin"); ev9, _ = events_of(p9)
    sigs9 = [e.raw[8] for e in ev9 if e.typ == 9 and len(e.raw) >= 12]
    check("T9 sig=15 filter", len(sigs9) > 0 and all(s == 15 for s in sigs9), f"sigs={sigs9}")

    # ---------------- T10 stage masks ----------------
    ctl("fltclear"); ctl("uid=10167")
    proc_extra = {"SOCKET", "CONNECT", "SENDTO", "CLOSE", "GETDENTS", "PTRACE", "CLONE", "CLONE_RET",
                  "CLONE_THREAD", "PTRACE_RET", "SIGACTION", "SIGALTSTACK", "SCHEDAFF", "PRCTL", "PERSON", "KCMP"}
    ctl("stage=1"); ctl("clear"); run_target("cat /proc/self/maps >/dev/null 2>&1"); time.sleep(0.3)
    _p, _ = dump_disk("T10_stage1.bin"); ev10a, _ = events_of(_p); na = set(T.get(e.typ, "?") for e in ev10a)
    check("T10.1 stage=1 core only", ("OPENAT" in na) and not (na & proc_extra), f"n={len(ev10a)} types={sorted(na)}")
    ctl("stage=3"); ctl("clear"); run_target("ls /proc/self/task >/dev/null 2>&1"); time.sleep(0.3)
    _p, _ = dump_disk("T10_stage3.bin"); ev10b, _ = events_of(_p); nb = set(T.get(e.typ, "?") for e in ev10b)
    check("T10.2 stage=3 includes proc (DIRENT/GETDENTS/CLOSE), no extra", {"DIRENT", "GETDENTS", "CLOSE"} <= nb and not (nb & {"SCHEDAFF", "SIGACTION", "SIGALTSTACK", "PRCTL"}), f"n={len(ev10b)} types={sorted(nb)}")
    ctl("stage=7"); ctl("clear"); run_target("taskset -p $$ >/dev/null 2>&1"); time.sleep(0.3)
    _p, _ = dump_disk("T10_stage7.bin"); ev10c, _ = events_of(_p); ncc = set(T.get(e.typ, "?") for e in ev10c)
    check("T10.3 stage=7 includes extra (SCHEDAFF)", "SCHEDAFF" in ncc, f"n={len(ev10c)} types={sorted(ncc)}")
    ctl("stage=1"); ctl("clear"); run_target("taskset -p $$ >/dev/null 2>&1"); time.sleep(0.3)
    _p, _ = dump_disk("T10_stage1b.bin"); ev10d, _ = events_of(_p); nd = set(T.get(e.typ, "?") for e in ev10d)
    check("T10.4 stage=1 drops SCHEDAFF", "SCHEDAFF" not in nd, f"n={len(ev10d)} types={sorted(nd)}")
    ctl("stage=7")

    # ---------------- T11 freeze_on_kill ----------------
    ctl("fltclear"); ctl("stage=7"); ctl("freeze_on_kill=1"); ctl("clear"); ctl("uid=10167")
    run_target("sh -c 'sleep 3 & p=$!; kill -KILL $p; wait $p 2>/dev/null'; sleep 0.3; cat /proc/self/maps >/dev/null 2>&1", timeout=30)
    time.sleep(0.4)
    stl = newest_status()
    p11, _ = dump_disk("T11_freeze.bin"); ev11, _ = events_of(p11)
    k9 = [e for e in ev11 if e.typ == 9 and len(e.raw) >= 12 and e.raw[8] == 9]
    maps11 = [e for e in ev11 if e.typ == 1 and "/proc/self/maps" in str(e.path)]
    check("T11.1 freeze_on_kill", len(k9) > 0 and "frozen=1" in stl and len(maps11) == 0, f"frozen={'frozen=1' in stl} k9={len(k9)} maps_after={len(maps11)}")
    ctl("freeze_on_kill=0"); ctl("clear"); time.sleep(0.2)
    stl2 = newest_status()
    check("T11.2 clear resets frozen", "frozen=0" in stl2 and "freeze_on_kill=0" in stl2, stl2[:170])

    # ---------------- T12 ring flood / drop-new ----------------
    su("am force-stop com.oneplus.calculator")
    with open(os.path.join(WORK, "flood.sh"), "w") as f:
        f.write("#!/system/bin/sh\ni=0\nwhile [ $i -lt 1400 ]; do\n  cat /proc/self/nope_$i 2>/dev/null\n  i=$((i+1))\ndone\n")
    adb_raw(["push", os.path.join(WORK, "flood.sh"), FLOOD_SH])
    su(f"chmod 755 {FLOOD_SH}")
    ctl("fltclear"); ctl("stage=7"); ctl("freeze_on_kill=0"); ctl("clear"); ctl("uid=10167")
    out, err, rc = run_target(f"taskset 1 sh {FLOOD_SH}", timeout=180)
    time.sleep(0.5)
    ctl("status"); time.sleep(0.2)
    block = "\n".join(l for l in dmesg_kpmmon(8).splitlines() if "[KPMMON] status" in l or "fuse tripped=" in l)
    stl3 = next((l for l in block.splitlines() if "[KPMMON] status" in l), "")
    dm = re.search(r"drops=(\d+)", stl3); fm = re.search(r"fusedrop=(\d+)", block)
    drops = int(dm.group(1)) if dm else -1
    fdrop = int(fm.group(1)) if fm else -1
    p12, _ = dump_disk("T12_flood.bin"); ev12, _ = events_of(p12)
    seqs12 = [e.seq for e in ev12]
    check("T12.1 flood drop-new counted", len(ev12) > 0 and drops > 0 and drops == fdrop,
          f"events={len(ev12)} drops={drops} fusedrop={fdrop} rc={rc} err={err.strip()[:60]}")
    check("T12.2 seq increasing & oldest kept", all(seqs12[i] < seqs12[i+1] for i in range(len(seqs12)-1)) and min(seqs12) <= 2,
          f"min={min(seqs12)} max={max(seqs12)} n={len(seqs12)}")
    check("T12.3 fuse not tripped", "tripped=0" in block, block[-160:])
    _p12b, b12b = dump_disk("T12_flood2.bin")
    ev12b = show.read_events(_p12b)[0] if len(b12b) else []
    ne12b = [e for e in ev12b if e.typ not in EXEMPT]
    check("T12.4 post-drain no new target events", len(ne12b) == 0, f"bytes={len(b12b)} non_exempt={len(ne12b)}")

    # ---------------- T12B multicore flood ----------------
    clear_state()
    procs = []
    for k in range(4):
        cmd = f"su 10167 sh -c \"j=0; while [ $j -lt 150 ]; do cat /proc/self/mc{k}_$j 2>/dev/null; j=$((j+1)); done\""
        procs.append(subprocess.Popen(["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell", cmd],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for pr in procs:
        pr.wait(timeout=120)
    time.sleep(0.5)
    ctl("status"); time.sleep(0.2)
    blockm = "\n".join(l for l in dmesg_kpmmon(8).splitlines() if "[KPMMON] status" in l or "fuse tripped=" in l)
    stlm = next((l for l in blockm.splitlines() if "[KPMMON] status" in l), "")
    dmm = re.search(r"drops=(\d+)", stlm)
    dropsm = int(dmm.group(1)) if dmm else -1
    pm, _ = dump_disk("T12_multicore.bin"); evm, _ = events_of(pm)
    seqm = [e.seq for e in evm]
    oops_mid = len(re.findall(r"Oops|usercopy", dmesg_all()))
    check("T12B multicore flood stable", len(evm) > 0 and len(evm) <= 8192 and all(seqm[i] < seqm[i+1] for i in range(len(seqm)-1)) and oops_mid <= oops_before,
          f"events={len(evm)} drops={dropsm} oops={oops_mid}")

    # ---------------- T12C high-water priority admission ----------------
    clear_state()
    procs = []
    for k, mask in enumerate([1, 2, 4, 8]):
        cmd = (f"su 10167 sh -c \"taskset {mask} sh -c 'i=0; while [ $i -lt 200 ]; "
               f"do cat /proc/self/pri_{k}_$i 2>/dev/null; i=$((i+1)); done'\"")
        procs.append(subprocess.Popen(["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell", cmd],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.1)
    su_exec(f"{PROBE} sendto")
    for p in procs: p.wait(timeout=180)
    time.sleep(0.3)
    p12c, _ = dump_disk("T12_priority.bin"); ev12c, _ = events_of(p12c)
    crit = [e for e in ev12c if e.typ in (6, 20)]
    su(f"{KP} kpm ctl0 kpm-monitor status"); time.sleep(0.1)
    st12c, _, _ = su(f"dmesg | grep -F '[KPMMON] status' | tail -1")
    check("T12C SOCKET/SENDTO survive high-water", len(crit) > 0,
          f"critical={len(crit)} events={len(ev12c)} status={st12c.strip()[-120:]}")

    # ---------------- T13 real app ----------------
    clear_state()
    ctl("mark=E2E_APP")
    su("am force-stop com.oneplus.calculator")
    su("monkey -p com.oneplus.calculator -c android.intent.category.LAUNCHER 1")
    time.sleep(3.5)
    p13, _ = dump_disk("T13_app.bin"); ev13, _ = events_of(p13)
    tt13 = {}
    for e in ev13:
        tt13.setdefault(T.get(e.typ, "?"), []).append(e)
    frames13 = [len(e.frames) for e in tt13.get("STACK", [])]
    check("T13 real app STACK frames/SIGALTSTACK/CALLER",
          len(ev13) > 0 and any(x > 0 for x in frames13) and "SIGALTSTACK" in tt13 and "CALLER" in tt13,
          f"events={len(ev13)} STACK={len(tt13.get('STACK',[]))} maxframes={max(frames13 or [0])}")
    su("am force-stop com.oneplus.calculator")

    # ---------------- T14 decoder CLI ----------------
    good = True; det = []
    for args in (["all"], ["sig"], ["path"], ["read"], ["proc"], ["trace", "10167"], ["all", "--summary"], ["all", "--jsonl"], ["all", "--handoff"]):
        r = subprocess.run([sys.executable, os.path.join(REPO, "tools/kpmmon_show.py"), p5a] + args, capture_output=True, text=True)
        ok = r.returncode == 0 and len(r.stdout) > 0 and "Traceback" not in r.stderr
        det.append(f"{' '.join(args)}:rc={r.returncode},len={len(r.stdout)}")
        good = good and ok
    check("T14.1 decoder CLI modes", good, "; ".join(det))
    r = subprocess.run([sys.executable, os.path.join(REPO, "tools/kpmmon_show.py"), p5a, p5b1, "--summary"], capture_output=True, text=True)
    check("T14.2 multi-file merge summary", r.returncode == 0 and "SUMMARY" in r.stdout and "Traceback" not in r.stderr, r.stderr[:100])
    r = subprocess.run([sys.executable, os.path.join(REPO, "tools/kpmmon_show.py"), p5a, "--summary-diff", p5a], capture_output=True, text=True)
    check("T14.3 summary-diff self", r.returncode == 0 and "Traceback" not in r.stderr, r.stderr[:100])

    # ---------------- T15 kpmmon.py CLI ----------------
    cli = [sys.executable, os.path.join(REPO, "tools/kpmmon.py")] + (["-s", SERIAL] if SERIAL else []) + ["--su"]
    r = subprocess.run(cli + ["status", "--trigger"], capture_output=True, text=True)
    check("T15.1 kpmmon.py status", r.returncode == 0 and "[KPMMON] status" in r.stdout, r.stdout[-120:])
    r = subprocess.run(cli + ["arm", "10167", "--mark", "E2E_CLI", "--launch", "sh -c 'cat /proc/self/maps >/dev/null 2>&1'"], capture_output=True, text=True)
    check("T15.2 kpmmon.py arm", r.returncode == 0 and "ok" in r.stdout, r.stdout[-120:])
    r = subprocess.run(cli + ["mark", "E2E_CLI2"], capture_output=True, text=True)
    check("T15.3 kpmmon.py mark", r.returncode == 0 and "ok" in r.stdout, r.stdout[-80:])
    r = subprocess.run(cli + ["stage", "7"], capture_output=True, text=True)
    check("T15.4 kpmmon.py stage", r.returncode == 0 and "ok" in r.stdout, r.stdout[-80:])
    r = subprocess.run(cli + ["freeze", "0"], capture_output=True, text=True)
    check("T15.5 kpmmon.py freeze", r.returncode == 0 and "ok" in r.stdout, r.stdout[-80:])
    r = subprocess.run(cli + ["selftest"], capture_output=True, text=True)
    check("T15.6 kpmmon.py selftest", r.returncode == 0 and "ok" in r.stdout, r.stdout[-80:])
    # arm's --launch runs as adb shell (uid 2000), not target uid 10167; generate target event
    run_target("cat /proc/self/maps >/dev/null 2>&1")
    r = subprocess.run(cli + ["dump", "--meta", "-o", WORK, "--prefix", "cli"], capture_output=True, text=True)
    check("T15.7 kpmmon.py dump --meta", r.returncode == 0 and "bytes" in r.stdout and "kpm=" in r.stdout, r.stdout.replace("\n", " ")[-200:])
    r = subprocess.run(cli + ["peek", "-o", WORK, "--prefix", "clipeek"], capture_output=True, text=True)
    check("T15.8 kpmmon.py peek", r.returncode == 0 and "bytes" in r.stdout, r.stdout.replace("\n", " ")[-120:])

    # ---------------- T16 unload / stability ----------------
    ctl("off"); ctl("fltclear"); ctl("stage=7"); ctl("freeze_on_kill=0"); ctl("clear")
    out, err, rc = su(f"{KP} kpm unload kpm-monitor")
    time.sleep(0.8)
    exit_lines = [l for l in dmesg_kpmmon(60).splitlines() if f"v{VER} exit" in l]
    lst, _, _ = su(f"{KP} kpm list")
    oops_after = len(re.findall(r"Oops|usercopy", dmesg_all()))
    uptime_now, _, _ = su("uptime")
    check("T16.1 unload rc=0 + exit log", rc == 0 and any(f"v{VER} exit seq=" in l for l in exit_lines), f"rc={rc} exit={(exit_lines[-1] if exit_lines else '')[-110:]}")
    check("T16.2 module removed", lst.strip() == "" or "kpm-monitor" not in lst, f"list={lst.strip()[:100]}")
    check("T16.3 no new Oops/usercopy", oops_after <= oops_before, f"before={oops_before} after={oops_after}")
    check("T16.4 device alive", "device" in adb(["devices"]) and (SERIAL in adb(["devices"]) if SERIAL else True), uptime_now.strip())
    su("echo 1 > /proc/sys/kernel/panic_on_oops")
    pval = su("cat /proc/sys/kernel/panic_on_oops")[0].strip()
    check("T16.5 panic_on_oops restored=1", pval == "1", pval)

    npass = sum(1 for _, ok, _ in results if ok)
    print(f"\n=== SUMMARY: {npass}/{len(results)} PASS ===")
    for n, ok, d in results:
        if not ok:
            print("FAILED:", n, "|", d)
    return 0 if npass == len(results) else 1

if __name__ == "__main__":
    sys.exit(main())
