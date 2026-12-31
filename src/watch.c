/* kpm-monitor v6.0.0 — App syscall 只读监视器（默认完全静默）
 *
 * v6.0.0 (2026-12-30): 稳定性架构重构（借 ftrace lockless ring / BPF ringbuf /
 *   KernelTrace ring.c / stackplz 内核早退过滤）：
 *   - 全局单锁 + 单 ring -> per-CPU 无锁 reserve/publish ring（src/ring.c），
 *     dedup 按 CPU 独立，128B 事件格式与 seq 全局单调保持不变；
 *   - fd_table / rs_table 全局锁 -> 32 条分桶锁，nofault 读用户缓冲移出锁外；
 *   - ctl0 动态入口过滤（pid=/comm=/path=，src/filter.c），零锁早退；
 *   - 修 ch_fds 仅按 fd 匹配的跨进程 read 劫持、sr_throttle hash 碰撞串号；
 *   - 补 openat 失败 PATH_RET（检测命中/未命中）与 CALLER 扩面（独立 cap）。
 *
 * 历史版本见 CHANGELOG.md。事件结构（128B 定长，小端）：
 *   u64 ts | u32 uid | u32 pid | u32 seq | u16 type | u16 n
 *   char comm[16] | char data[88]
 *
 *
 * v5.7.1 (2026-12-02): 4.4 内核适配——BW_CALLER / KILL_SITE 在 4.4 改走
 *   _task_pt_reg(current)（sys_* 直参无 pt_regs 槽），4.19 仍走 fargs->arg0；
 *   sys_kcmp 在 4.4 改挂 hook_syscalln(272)，避开 8B weak stub 的 16B 写穿。
 * v5.7.0 (2026-11-30): BW_CALLER — OPENAT/GETDENTS 附用户态 pc/lr（仅 /proc/）。
 *
 * v5.2.0 (2026-11-24): 根因修复（30s 烧光预算）— 双账本熔断：
 *   账本A commit 100万(落盘数，8分钟窗口) + 账本B raw 400万硬顶(防纯dedup洪水)，
 *   取先触发者；信号/退出/CLONE_THREAD 入口限流(256/256/512)，"谁杀的"证据保留；
 *   读回 v4.9.3 窄表(不用宽表避免慢路径回归)；移除速率门(避免误触发丢现场)。
 * v5.1.0 (2026-11-24): 4 new low-freq hooks + decoder upgrades:
 *   SIGACTION(32)/SIGALTSTACK(33)/SCHEDAFF(34)/PREAD(35) + PREAD_SAMPLE(36),
 *   pread param cap 512 + sample cap 256 (independent, no ring flood),
 *   statx mask via PATH_RET.d30 (anti-tamper), socket/connect decoder.
 * v5.0.0 (2026-11-24): auto-fuse + collection fixes:
 *   auto-fuse 20万 events per arm; PROC_READ big-read chunked (TracerPid
 *   zero-hit root cause); PTRACE_RET TRACEME-only; clear resets sample cap;
 *   path hooks after-record ret; clone thread events; CTL off/fuse status.
 * v4.9.5（2026-11-24）：默认完全静默——未设 uid 一个事件都不记；设 uid 后才捕获。
 * v4.9.4（2026-11-24）：默认静默——未设 uid 只记信号/退出，路径/读/DIRENT 不记；
 *   uid=0 恢复全 app 模式，uid=NNNN 只监控目标。避免加载即全量抓导致卡死。
 * v4.9.3（2026-11-24）：回归 bbw 哲学——read 只处理关心的 fd(wanted标记，openat时按
 *   路径决定)，不关心的 socket/so/apk fd 从第一次 read 就零锁 return；配合熔断。
 * v4.9.2（2026-11-24）：无锁快速路径——熔断 fd 的 read 零锁跳过(9万次/秒->0)，
 *   done 标志原子化。
 * v4.9.1（2026-11-24）：高频 read 降载——maps 采样熔断(采满2048后跳过)、
 *   READ 事件节流(首次/长度变化/每256次)、last_len 缓存，锁操作降 2/3。
 * v4.9.0（2026-11-23）：PROC_READ(27)/DIRENT(28)/PTRACE_RET(29) 内容级侦察——
 *   read after 采样 /proc/self/status(TracerPid)、net/tcp(端口)、task(线程名)；
 *   getdents64 after 采样目录项名；ptrace 解码 request+ret(TRACEME 反调试)。
 * v4.8.2（2026-11-23）：独立采样表 rs_table——v4.8.1 依赖 fd_table（容量 1024）
 *   建条目，但 fdreg 实测 11215 远超容量、8 槽探测全满，私有 fd（fd=130）建不成
 *   条目 -> type 26 零触发。本版按 (pid,fd) 独立累加，与路径登记彻底解耦。
 * v4.8.1（2026-11-23）：fd_acc_sample 为未登记路径的私有 fd 动态建采样条目。
 * v4.8.0（2026-11-23）：通用 READ 短读采样（type 26, BW_READ_SAMPLE）——
 *   对所有 len<=8 的 read 按 (pid,fd) 累加 64B 块，不依赖 fd 是否有路径，
 *   用于抓逐字节扫 /proc 或私有 fd 时读到的实际内容（判决点前的匹配串）。
 *   独立于 MAPS_SAMPLE 的 2048 上限，本类型 cap 512 条。
 *
 * 阶段1 扩展（2026-11-23）：
 *   - 事件 64B->128B（data 88B，路径不再 23 字符截断），ring 1024->4096
 *   - CTL0: clear 清空 ring；uid=NNNN 只记目标 uid（信号/退出类豁免）
 *   - 新增 hook: close / exit / statx / connect / sendto / getdents64 / read(记录)
 *   - fd->路径表：openat 成功后登记 (pid,fd)->路径，read/close 带出路径
 *
 * 跨内核纪律（4.4.302 / 4.19.325 实测）：
 *   - 4.4 导出 sys_*；4.19 导出 __arm64_sys_*，resolve_sys() 自动回退
 *   - 4.19 的 __arm64_sys_* 是 pt_regs 单参包装，参数在 regs->regs[0..5]，
 *     所有取参统一走 sysarg()
 *   - getuid/getpid 必须用 sys_ 全名解析
 *   - 不 hook mmap/mprotect/prctl（v3 实测杀 app 的热路径）
 *
 * 事件结构（128B 定长，小端）：
 *   u64 ts | u32 uid | u32 pid | u32 seq | u16 type | u16 n
 *   char comm[16] | char data[88]
 */
#include <compiler.h>
#include <hook.h>
#include <kpmodule.h>
#include <kputils.h>
#include <ksyms.h>
#include <ktypes.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <asm/current.h>
#include <stdbool.h>
#include <stddef.h>
#include <syscall.h>
#include <bw_ring.h>
#include <bw_filter.h>

typedef unsigned long ulong_t;
typedef unsigned short u16_t;
typedef unsigned int u32_t;
typedef unsigned char u8_t;

/* ---------- 事件类型 ---------- */
enum {
    BW_OPENAT = 1, BW_READLINKAT, BW_FACCESSAT, BW_FSTATAT, BW_EXECVE,
    BW_SOCKET, BW_CLONE_PROC, BW_PTRACE, BW_KILL, BW_TGKILL, BW_TKILL,
    BW_EXIT_GROUP, BW_SIGQUEUE, BW_TGSIGQUEUE, BW_LIFECYCLE, BW_READCH,
    BW_CLOSE = 17, BW_EXIT, BW_CONNECT, BW_SENDTO, BW_GETDENTS, BW_STATX,
    BW_READ = 23, BW_READS = 25, BW_READ_SAMPLE = 26,
    BW_PROC_READ = 27, BW_DIRENT = 28, BW_PTRACE_RET = 29,
    BW_PATH_RET = 30,  /* v5.0 #4: 路径类 syscall 的返回值（检测是否命中） */
    BW_CLONE_THREAD = 31,  /* v5.0 #5: 线程创建（CLONE_THREAD），看检测线程诞生 */
    BW_SIGACTION = 32,     /* v5.1: rt_sigaction — 自杀/崩溃 handler 安装（前置准备） */
    BW_SIGALTSTACK = 33,   /* v5.1: sigaltstack — xcrash 备用信号栈特征 */
    BW_SCHEDAFF = 34,      /* v5.1: sched_getaffinity — 反调试/反模拟器查 CPU 拓扑 */
    BW_PREAD = 35,         /* v5.1: pread64 参数（fd/count/offset） */
    BW_PREAD_SAMPLE = 36,  /* v5.1: pread64 内容采样（大块 64B 分块，独立 cap） */
    BW_PRCTL = 37,         /* v5.4: prctl — PR_SET_DUMPABLE/PR_SET_NAME/PR_SET_SECCOMP（壳改自身状态逃避检测） */
    BW_PERSONALITY = 38,   /* v5.4: personality — ADDR_NO_RANDOMIZE（反 ASLR/反模拟器） */
    BW_CALLER = 40,         /* v5.7: 路径类 syscall 的用户态调用者 (pc/lr) */
    BW_STACK = 41,          /* v6.0 F1: 有界用户态 FP 栈回溯 */
    BW_CLONE_RET = 42,      /* v6.0 F2: clone 返回子 pid/tid */
    BW_MINCORE = 43,        /* v6.0 F5: mincore VMA 间隙探测 */
    BW_PIDFD_SIGNAL = 44,   /* v6.0 F5: pidfd_send_signal 第二条致命信号路径 */
    BW_MPROTECT = 45,       /* v7.0.4 Phase 2: RWX/JIT/inline-hook/anti-dump */
    BW_MMAP = 46,           /* v7.0.4: 注入映射/memfd */
    BW_IOCTL = 47,          /* v7.0.4: /proc/self/mem 等控制面 */
    BW_FCNTL = 48,          /* v7.0.4: fd 复制/克隆/状态 */
    BW_BIND = 49,           /* v7.0.4: 端口绑定（frida-server 端口检测） */
    BW_GETSOCKOPT = 50,     /* v7.0.4: SO_DEBUG/(sockopt) 反调试 */
    BW_ACCEPT4 = 51,        /* v7.0.4: 入站连接观测 */
    BW_SIGPROCMASK = 52,    /* v7.0.4: 信号屏蔽 */
    BW_WAIT4 = 53,          /* v7.0.4: 子进程等待/ptrace 检测 */
    BW_PROCVMREAD = 54,     /* v7.0.4: 跨进程内存读取 */
    BW_READ_FULL = 55,      /* v7.0.4 Phase 3b: 全量内容分块流（64B/块，按 fd 重组） */
    /* v7.0.4 Phase 3c: 补齐 read 系/网络数据面盲区（纯参数 u64 槽位载荷） */
    BW_SENDMSG = 56,        /* sendmsg(fd,msg,flags) */
    BW_RECVFROM = 57,       /* recvfrom(fd,buf,len,flags,addr,addrlen) */
    BW_RECVMSG = 58,        /* recvmsg(fd,msg,flags) */
    BW_READV = 59,          /* readv(fd,iov,iovcnt) */
    BW_PREADV = 60,         /* preadv(fd,iov,iovcnt,pos) */
    BW_PREADV2 = 61,        /* preadv2(fd,iov,iovcnt,pos,flags) */
    BW_SENDFILE = 62,       /* sendfile(out_fd,in_fd,offset,count) */
    BW_SPLICE = 63,         /* splice(fd_in,off_in,fd_out,off_out,len,flags) */
    BW_COPY_FILE_RANGE = 64,/* copy_file_range(fd_in,off_in,fd_out,off_out,len,flags) */
    BW_GETSOCKNAME = 65,    /* getsockname(fd,addr,addrlen) */
    BW_GETPEERNAME = 66,    /* getpeername(fd,addr,addrlen) */
    BW_FULL_META = 67,      /* v7.0.8: 全量流元数据（fd,stream,path），新流/换文件时发一次 */
    BW_PROCVMWRITE = 68,    /* v7.10.0: process_vm_writev（注入写内存方向，纯参数） */
    BW_STACK_EXT = 69,      /* v7.11.0: 栈回溯续帧（最多再 10 帧） */
    BW_CONTENT_RANGE = 70   /* v7.11.0: 无用户 buffer 的内容范围（sendfile/splice/copy_file_range/mmap），宿主抓取 */
};
#define BW_READ_SAMPLE_CAP 512
#define BW_PROC_SAMPLE_CAP 512
#define BW_PREAD_SAMPLE_CAP 256   /* v5.1: pread 采样独立 cap，256 块=16KB，不挤爆 ring */
/* v7.0.4 Phase 3b: 全量内容流（ctl0 full=1 开启）。每 fd 上限 256KB，每 read 最多 512B，
 * 全局 200k 块硬顶；64B 一块，事件 55 按 (pid,fd,off) 重组，不做 needle 过滤。 */
#define BW_FULL_PER_READ 65536
#define BW_FULL_CAP_BYTES 262144u
#define BW_FULL_TABLE_N 128
#define BW_FULL_GLOBAL_CAP 200000u
#define BW_PREAD_PARAM_CAP 512    /* v5.1: pread 参数事件 cap，防定点重复读耗光全局预算 */
#define BW_SIG_FIRST 9
#define BW_SIG_LAST  14
#define EVT_SZ   128
#define PAYLOAD  88

/* 32 striped locks for fd_table and rs_table: replaces one global spinlock.
 * Different (pid,fd) buckets on different CPUs no longer contend on one cache line. */
#define BW_STRIPES 32
static volatile int fd_locks[BW_STRIPES];
static volatile int rs_locks[BW_STRIPES];
static inline void fd_lock_a(unsigned int h) {
    volatile int *l = &fd_locks[h & (BW_STRIPES - 1)];
    while (__atomic_test_and_set(l, __ATOMIC_ACQUIRE))
        while (*l) { asm volatile("yield" ::: "memory"); }
}
static inline void fd_lock_r(unsigned int h) {
    __atomic_clear(&fd_locks[h & (BW_STRIPES - 1)], __ATOMIC_RELEASE);
}
static inline void rs_lock_a(unsigned int h) {
    volatile int *l = &rs_locks[h & (BW_STRIPES - 1)];
    while (__atomic_test_and_set(l, __ATOMIC_ACQUIRE))
        while (*l) { asm volatile("yield" ::: "memory"); }
}
static inline void rs_lock_r(unsigned int h) {
    __atomic_clear(&rs_locks[h & (BW_STRIPES - 1)], __ATOMIC_RELEASE);
}

static int bbw_strlen(const char *s) {
    int n = 0;
    while (s[n] && n < 4096) n++;
    return n;
}

static volatile int full_on;   /* v7.0.4 Phase 3b 全量内容流开关（定义见 full_table 处） */
static volatile int compat_on = 1;  /* v7.0.7: 32 位 compat 钩子事件开关（ctl0 compat=0|1） */
static int compat_hooked = 0;       /* 已安装的 compat 钩子数 */
static int full_match(u32_t pid, const char *path);   /* v7.0.5 前向声明 */
static int fd_path_lookup(int fd, char *out, int outlen);   /* v7.10.0 前向声明 */
static void content_range_emit(u32_t pid, int fd, int op, long long off, long long len);  /* v7.11.0 */
static char full_path_sub[48]; /* v7.0.5 fullpath= 路径子串过滤（空=不过滤） */
static volatile int full_sub_on; /* fullpath 子串是否生效（release/acquire 保护字符串读） */
static u32_t full_pid;         /* v7.0.5 fullpid= 只采该 pid（0=全部） */
static u32_t full_cap_bytes = 262144u; /* v7.0.5 fullcap= 每 fd 字节上限 */

/* ---------- 内核符号与 ABI ---------- */
static long (*getuid_p)(void) = 0;
static long (*getpid_p)(void) = 0;
static ulong_t (*copy_to_user_p)(void *, const void *, ulong_t) = 0;
static long (*strncpy_from_user_p)(char *, const void *, long) = 0;
static long (*bpf_cfu_p)(void *, u32_t, const void *) = 0;   /* bpf_copy_from_user: (dst,size,src)! */
static long (*probe_ur_p)(void *, const void *, unsigned long) = 0;
/* v7.0.4 Phase 3a: fget + d_path 反查 fd 路径（覆盖模块加载前已打开的 fd） */
static void *(*fget_p)(unsigned int) = 0;
static void (*fput_p)(void *) = 0;
static char *(*d_path_p)(const void *, char *, int) = 0;
static volatile int fdpath_on = 0;
static ulong_t dbg_fdpath_hit = 0, dbg_fdpath_miss = 0;
static long (*nofault_p)(void *, const void *, unsigned long) = 0;
/* 统一读用户内存入口：签名固定 (dst,src,len)。bpf_copy_from_user 的参数顺序是
 * (dst,size,src)，直接当 (dst,src,len) 调用会把用户指针当 size，触发
 * mm/usercopy.c usercopy_abort BUG（v6.0.5–6.0.8 在 8T 上死机的根因）。 */
static long user_read_impl(void *dst, const void *src, unsigned long len) {
    if (bpf_cfu_p) return bpf_cfu_p(dst, (u32_t)len, src);
    if (probe_ur_p) return probe_ur_p(dst, src, len);
    if (nofault_p) return nofault_p(dst, src, len);
    return -1;
}
static long (*user_read_p)(void *, const void *, unsigned long) = user_read_impl;
static int comm_off = -1;
static int compat_arm64 = 0;
static int regs_mode = 0;

/* 4.19: __arm64_sys_* 单参 pt_regs，真实参数在 regs->regs[0..5] */
static inline ulong_t sysarg(void *f, int n) {
    if (regs_mode) {
        ulong_t regs = ((hook_fargs8_t *)f)->arg0;
        return *(ulong_t *)((char *)regs + n * 8);
    }
    return ((hook_fargs8_t *)f)->args[n];
}

static void *resolve_sys(const char *name) {
    void *p = 0;
    if (regs_mode) {
        /* arm64 4.19: sys_call_table[92] 指向 __arm64_sys_arm64_personality
         * (arch/arm64/kernel/sys.c: #define __arm64_sys_personality
         *  __arm64_sys_arm64_personality)，而通用 __arm64_sys_personality
         * 不在 sys_call_table 里，钩它永远不触发。这里优先解析真实入口。 */
        const char *pn = "sys_personality";
        int eq = 1;
        for (int i = 0;; i++) {
            if (pn[i] != name[i]) { eq = 0; break; }
            if (!pn[i]) break;
        }
        if (eq) {
            p = (void *)kallsyms_lookup_name("__arm64_sys_arm64_personality");
            if (p) { compat_arm64++; return p; }
        }
        /* v7.0.4: arm64 sys_call_table[71] 指向 __arm64_sys_sendfile64（通用
         * __arm64_sys_sendfile 不在表里），钩错的包装永不触发。优先真实入口。 */
        const char *sn = "sys_sendfile";
        eq = 1;
        for (int i = 0;; i++) {
            if (sn[i] != name[i]) { eq = 0; break; }
            if (!sn[i]) break;
        }
        if (eq) {
            p = (void *)kallsyms_lookup_name("__arm64_sys_sendfile64");
            if (p) { compat_arm64++; return p; }
        }
    }
    p = (void *)kallsyms_lookup_name(name);
    if (p) return p;
    const char *base = name;
    if (base[0]=='s' && base[1]=='y' && base[2]=='s' && base[3]=='_') base += 4;
    char b[64];
    const char *pre = "__arm64_sys_";
    int i = 0;
    while (pre[i] && i < (int)sizeof(b) - 1) { b[i] = pre[i]; i++; }
    int j = 0;
    while (base[j] && i + j < (int)sizeof(b) - 1) { b[i + j] = base[j]; j++; }
    b[i + j] = 0;
    p = (void *)kallsyms_lookup_name(b);
    if (p) compat_arm64++;
    return p;
}

static void derive_comm_off(void) {
    ulong_t it = (ulong_t)kallsyms_lookup_name("init_task");
    if (!it) return;
    for (int off = 0x40; off < 0x1000; off += 4) {
        const char *c = (const char *)it + off;
        if (c[0]=='s' && c[1]=='w' && c[2]=='a' && c[3]=='p' &&
            c[4]=='p' && c[5]=='e' && c[6]=='r' &&
            (c[7] == 0 || c[7] == '/')) { comm_off = off; return; }
    }
}

/* bw_hook_fill_comm 定义在下方回调区（v6.0 回调集中处） */

/* 4.19 上 KP 的 compat_strncpy_from_user 不可靠，优先内核 strncpy_from_user，
 * 再退 nofault 逐字节读，最后才用 KP helper */
static long bbw_copy_path(char *dst, const void *src, long n) {
    long r = -1;
    if (strncpy_from_user_p) {
        r = strncpy_from_user_p(dst, src, n);
        if (r > 0) return r;
    }
    if (user_read_p && src) {
        long off = 0;
        char c = 0;
        while (off < n) {
            if (user_read_p(&c, (const char *)src + off, 1) != 0) break;
            dst[off] = c;
            if (!c) return off;
            off++;
        }
        if (off > 0) return off;
    }
    return compat_strncpy_from_user(dst, (const char __user *)src, n);
}

/* ---------- fd -> 路径表（pid+fd 哈希） ---------- */
static ulong_t dbg_fd_evict = 0;   /* F3: fd 表满淘汰计数（status 输出） */
#define FD_TABLE_N 4096   /* v6.0 F3: 从 1024 扩容，配合 32 条分桶锁 */
#define FD_PATH_LEN 64
struct fd_path { u32_t pid; int fd; ulong_t reads; u32_t nsamp, acc_n; u32_t interesting;
                 u32_t done, wanted; int last_len;   /* v4.9.x 降载：熔断 + 关心标记 + 长度缓存 */
                 char path[FD_PATH_LEN]; char acc[64]; };
static struct fd_path fd_table[FD_TABLE_N];

/* v5.5: 未登记路径 fd 的短读节流表（无锁原子计数）。
 * 根因：fd_note_read 找不到 fd_table 条目时 reads=0、last_len=-1，
 * 导致 on_read 节流条件 last_len != rdlen 恒真 → 每次 read 都发 BW_READ，
 * Thread-19 逐字节扫 fd=303(len=1) 能把 raw 账本打到 400 万触发熔断。
 * 这里给"未登记 fd 的重复短读"每 256 次才放行 1 次事件，保留首次+长度变化特征。 */
#define SR_THROTTLE_MASK 255u
static volatile u32_t sr_throttle[FD_TABLE_N];  /* 每个 (pid,fd) 槽的真实短读次数（未压缩） */
static volatile u32_t sr_pid[FD_TABLE_N];       /* 槽归属 pid（status 精确计数用） */
static volatile int   sr_fd[FD_TABLE_N];        /* 槽归属 fd */

static unsigned int fd_hash(u32_t pid, int fd) {
    return (pid * 2654435761u + (u32_t)fd) & (FD_TABLE_N - 1);
}
/* v4.9.2 无锁快速路径：采样熔断的 fd 直接跳过整个 on_read 采样链。
 * 只读原子 load，不碰全局锁——逐字节扫 maps 的 9 万次/秒 read 全部走这里，
 * 锁操作从 9 万降到 0。pid/fd 与 fd_put/fd_del 的普通写并发读后果可接受
 * （最坏是多走一次锁路径或漏一次采样，采样早已满）。 */
static inline int fd_skip_read(u32_t pid, int fd) {
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if ((u32_t)__atomic_load_n(&e->pid, __ATOMIC_RELAXED) != pid) continue;
        if ((int)__atomic_load_n(&e->fd, __ATOMIC_RELAXED) != fd) continue;
        /* 已登记且不关心 / 已采满 -> 跳过；未登记(fd_put尚未跑) -> 不跳过，走慢路径 */
        if (!__atomic_load_n(&e->wanted, __ATOMIC_ACQUIRE)) {
            /* v7.0.4: full=1 时，路径 interesting 的 fd 也走慢路径做全量内容流 */
            if (__atomic_load_n(&full_on, __ATOMIC_RELAXED) &&
                __atomic_load_n(&e->interesting, __ATOMIC_RELAXED) &&
                full_match(pid, e->path))
                return 0;
            return 1;
        }
        return __atomic_load_n(&e->done, __ATOMIC_ACQUIRE);
    }
    return 0;   /* 未登记：交给慢路径 fd_note_read（它拿锁填路径） */
}

static int proc_sample_wanted(const char *p);   /* v4.9.3 前向声明 */
static int path_interesting(const char *p);     /* v7.0.4 前向声明 */
static void fd_put(u32_t pid, int fd, const char *path) {
    if (!path || fd < 0) return;
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    struct fd_path *victim = 0;
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == 0 || (e->pid == pid && e->fd == fd)) {
            victim = e; break;
        }
        if (!victim || e->reads < victim->reads) victim = e;
    }
    if (victim) {
        if (victim->pid && !(victim->pid == pid && victim->fd == fd)) dbg_fd_evict++;
        struct fd_path *e = victim;
        e->pid = pid; e->fd = fd;
        e->reads = 0; e->nsamp = 0; e->acc_n = 0; e->last_len = -1;
        __atomic_store_n(&e->done, 0, __ATOMIC_RELEASE);
        /* 窄表 proc_sample_wanted：不用 path_interesting 宽表，避免无关 fd
         * 翻成 wanted=1 走采样慢路径制造锁洪水。 */
        __atomic_store_n(&e->wanted, (u32_t)proc_sample_wanted(path), __ATOMIC_RELEASE);
        __atomic_store_n(&e->interesting, (u32_t)path_interesting(path), __ATOMIC_RELEASE);
        int k = 0;
        while (k < FD_PATH_LEN - 1 && path[k]) { e->path[k] = path[k]; k++; }
        e->path[k] = 0;
    }
    fd_lock_r(h);
}
static void fd_get(u32_t pid, int fd, char *out, int outlen) {
    out[0] = 0;
    if (outlen < 1) return;
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) {
            int k = 0;
            while (k < outlen - 1 && e->path[k]) { out[k] = e->path[k]; k++; }
            out[k] = 0;
            break;
        }
    }
    fd_lock_r(h);
}
/* 一次读取事件里同时取路径、递增读计数并决定是否采样（单桶锁） */
static void fd_note_read(u32_t pid, int fd, ulong_t *reads, u32_t *nsamp,
                         int len, u32_t *done, int *last_len,
                         char *out, int outlen) {
    *reads = 0; *nsamp = 0; *done = 0; *last_len = -1;
    if (out && outlen > 0) out[0] = 0;
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid != pid || e->fd != fd) continue;
        e->reads++;
        *reads = e->reads;
        *nsamp = e->nsamp;
        *done = e->done;
        *last_len = e->last_len;   /* 上一次长度（更新前），供节流判断 */
        if (len > 0 && len != e->last_len) e->last_len = len;
        if (out && outlen > 0) {
            int k = 0;
            while (k < outlen - 1 && e->path[k]) { out[k] = e->path[k]; k++; }
            out[k] = 0;
        }
        break;
    }
    fd_lock_r(h);
}
/* maps 连续 64B 块采样：nofault 读用户缓冲在桶锁【外】完成，锁内只推进偏移。
 * 上限 2048 条 = 128KB 连续 maps 原文。 */
static int fd_acc_sample(u32_t pid, int fd, const void *ubuf, int len,
                         char *out64, ulong_t *start, u32_t cap) {
    int ready = 0;
    if (!ubuf || len <= 0 || !user_read_p) return 0;
    char tmp[64];
    int avail = len < 64 ? len : 64;
    if (user_read_p(tmp, ubuf, avail) != 0) return 0;
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid != pid || e->fd != fd) continue;
        int space = 64 - (int)e->acc_n;
        int take = avail < space ? avail : space;
        if (take > 0) {
            for (int k = 0; k < take; k++) e->acc[e->acc_n + k] = tmp[k];
            e->acc_n += (u32_t)take;
        }
        if (e->acc_n == 64 && e->nsamp < cap) {
            for (int k = 0; k < 64; k++) out64[k] = e->acc[k];
            *start = e->reads - 63;
            e->nsamp++;
            e->acc_n = 0;
            ready = 1;
            if (e->nsamp >= cap) __atomic_store_n(&e->done, 1, __ATOMIC_RELEASE);
        }
        break;
    }
    fd_lock_r(h);
    return ready;
}
static void fd_del(u32_t pid, int fd) {
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { e->pid = 0; e->fd = 0; break; }
    }
    fd_lock_r(h);
}
static void fd_table_clear(void) {
    for (int i = 0; i < FD_TABLE_N; i++) {
        unsigned int h = (unsigned int)i & (BW_STRIPES - 1);
        fd_lock_a(h);
        fd_table[i].pid = 0; fd_table[i].fd = 0;
        fd_table[i].reads = 0; fd_table[i].nsamp = 0; fd_table[i].acc_n = 0;
        fd_lock_r(h);
    }
}

/* v7.0.6: fd_path_lookup 反查到的路径写回 fd 表，后续 read 直接命中，不再每次 d_path */
static void fd_cache_path(u32_t pid, int fd, const char *path) {
    unsigned int h = fd_hash(pid, fd);
    fd_lock_a(h);
    struct fd_path *slot = 0;
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { slot = e; break; }
        if (!slot && e->pid == 0) slot = e;
    }
    if (slot) {
        if (slot->pid == 0) {
            slot->pid = pid; slot->fd = fd; slot->reads = 0; slot->nsamp = 0;
            slot->acc_n = 0; slot->done = 0; slot->last_len = -1;
        }
        int k = 0;
        while (k < FD_PATH_LEN - 1 && path[k]) { slot->path[k] = path[k]; k++; }
        slot->path[k] = 0;
        __atomic_store_n(&slot->wanted, (u32_t)proc_sample_wanted(path), __ATOMIC_RELEASE);
        __atomic_store_n(&slot->interesting, (u32_t)path_interesting(path), __ATOMIC_RELEASE);
    }
    fd_lock_r(h);
}

/* ---------- v4.8.2 独立短读采样表 ---------- */
#define RS_TABLE_N 512
struct rs_acc { u32_t pid; int fd; u32_t reads, nsamp, acc_n; char acc[64]; };
static struct rs_acc rs_table[RS_TABLE_N];
/* v7.0.4 Phase 3b 全量内容流状态表（按 pid+fd，记录累计偏移与已采字节数） */
struct full_acc { u32_t pid; int fd; u32_t gen; u32_t ph; ulong_t off; ulong_t bytes; u32_t capped; u32_t pad2; };
static struct full_acc full_table[BW_FULL_TABLE_N];
static ulong_t dbg_readfull = 0, dbg_readfull_cap = 0;
static ulong_t hstream_meta_emitted = 0;   /* v7.0.8 FULL_META 事件计数（status 诊断） */
static unsigned int rs_hash(u32_t pid, int fd) {
    return (pid * 2654435761u + (u32_t)fd) & (RS_TABLE_N - 1);
}
static void rs_table_clear(void) {
    for (int i = 0; i < RS_TABLE_N; i++) {
        unsigned int h = (unsigned int)i & (BW_STRIPES - 1);
        rs_lock_a(h);
        rs_table[i].pid = 0; rs_table[i].fd = 0;
        rs_table[i].reads = 0; rs_table[i].nsamp = 0; rs_table[i].acc_n = 0;
        rs_lock_r(h);
    }
}
static int rs_sample(u32_t pid, int fd, const void *ubuf, int len,
                     char *out64, ulong_t *start, u32_t cap) {
    int ready = 0;
    if (!ubuf || len <= 0 || !user_read_p) return 0;
    char tmp[64];
    int avail = len < 64 ? len : 64;
    if (user_read_p(tmp, ubuf, avail) != 0) return 0;
    unsigned int h = rs_hash(pid, fd);
    rs_lock_a(h);
    struct rs_acc *slot = 0;
    for (int i = 0; i < 8; i++) {
        struct rs_acc *e = &rs_table[(h + i) & (RS_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { slot = e; break; }
        if (!slot && e->pid == 0) slot = e;
    }
    if (!slot) { rs_lock_r(h); return 0; }
    if (slot->pid == 0) {
        slot->pid = pid; slot->fd = fd;
        slot->reads = 0; slot->nsamp = 0; slot->acc_n = 0;
    }
    slot->reads++;
    int space = 64 - (int)slot->acc_n;
    int take = avail < space ? avail : space;
    if (take > 0) {
        for (int k = 0; k < take; k++) slot->acc[slot->acc_n + k] = tmp[k];
        slot->acc_n += (u32_t)take;
    }
    if (slot->acc_n == 64 && slot->nsamp < cap) {
        for (int k = 0; k < 64; k++) out64[k] = slot->acc[k];
        *start = slot->reads - 63;
        slot->nsamp++;
        slot->acc_n = 0;
        ready = 1;
    }
    rs_lock_r(h);
    return ready;
}

static inline void emit(u16_t type, const char *data, int len);
/* v7.0.4 Phase 3b: 全量内容流（只在 after hook 调，buf 已是读到的真实内容）。
 * 不睡眠、只 nofault 读用户 buffer，每块 64B 发 BW_READ_FULL，按 fd 累计偏移。 */
static void full_table_clear(void) {
    for (unsigned int i = 0; i < BW_FULL_TABLE_N; i++) {
        unsigned int h = (unsigned int)i & (BW_STRIPES - 1);
        rs_lock_a(h);
        full_table[i].pid = 0; full_table[i].fd = 0;
        full_table[i].off = 0; full_table[i].bytes = 0;
        full_table[i].gen = 0; full_table[i].ph = 0; full_table[i].capped = 0;
        rs_lock_r(h);
    }
}
static unsigned int full_active_fds(void) {
    unsigned int c = 0;
    for (unsigned int i = 0; i < BW_FULL_TABLE_N; i++)
        if (__atomic_load_n(&full_table[i].pid, __ATOMIC_RELAXED)) c++;
    return c;
}
static u32_t full_path_hash(const char *p) {
    u32_t h = 2166136261u;
    while (p && *p) { h ^= (u8_t)*p++; h *= 16777619u; }
    return h & 0x7fffffffu;
}
static void full_capture_ex(u32_t pid, int fd, u32_t ph, const char *path,
                            const char *ubuf, long n, long long pos) {
    if (!full_on || !user_read_p || !ubuf || n <= 0) return;
    if (__atomic_load_n(&dbg_readfull, __ATOMIC_RELAXED) >= BW_FULL_GLOBAL_CAP) {
        __atomic_add_fetch(&dbg_readfull_cap, 1, __ATOMIC_RELAXED);
        return;
    }
    unsigned int h = rs_hash(pid, fd);
    rs_lock_a(h);
    struct full_acc *slot = 0;
    for (int i = 0; i < 8; i++) {
        struct full_acc *e = &full_table[(h + i) & (BW_FULL_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { slot = e; break; }
        if (!slot && e->pid == 0) slot = e;
    }
    if (!slot) { rs_lock_r(h); return; }
    int new_stream = 0;
    if (slot->pid == 0) {
        slot->pid = pid; slot->fd = fd; slot->off = 0; slot->bytes = 0;
        slot->ph = ph; slot->gen = 1; slot->capped = 0;
        new_stream = 1;
    } else if (slot->ph != ph) {
        /* fd 复用（close 后重新 open 指向别的文件）：路径哈希变了就从头计 */
        slot->off = 0; slot->bytes = 0; slot->ph = ph; slot->capped = 0;
        slot->gen++;
        if (slot->gen == 0) slot->gen = 1;
        new_stream = 1;
    }
    u32_t fcap = __atomic_load_n(&full_cap_bytes, __ATOMIC_RELAXED);
    if (fcap < 1024u) fcap = 1024u;
    if (new_stream) {
        /* v7.0.8: 新流首块前发 FULL_META(67) 携带路径，宿主 --read 直接按流取路径 */
        u32_t nsid = slot->gen;
        char meta[PAYLOAD];
        for (int i = 0; i < PAYLOAD; i++) meta[i] = 0;
        *(int *)&meta[0] = fd;
        *(u32_t *)&meta[4] = nsid;
        for (int i = 0; i < 79 && path && path[i]; i++) meta[8 + i] = path[i];
        rs_lock_r(h);
        emit(BW_FULL_META, meta, PAYLOAD);
        __atomic_add_fetch(&hstream_meta_emitted, 1, __ATOMIC_RELAXED);
        /* 重新拿锁继续走数据路径（避免在锁内 emit）；v7.10.0: 重新校验 gen，
         * 并发换文件/换槽时不再往新流写数据（旧版可能漏 meta） */
        rs_lock_a(h);
        slot = 0;
        for (int i = 0; i < 8; i++) {
            struct full_acc *e = &full_table[(h + i) & (BW_FULL_TABLE_N - 1)];
            if (e->pid == pid && e->fd == fd && e->gen == nsid) { slot = e; break; }
        }
        if (!slot) { rs_lock_r(h); return; }
    }
    if (slot->bytes >= fcap) {
        int mark = !slot->capped;
        u32_t msid = slot->gen;
        ulong_t moff = slot->off;
        slot->capped = 1;
        rs_lock_r(h);
        if (mark) {
            char ev[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) ev[i] = 0;
            *(int *)&ev[0] = fd;
            *(int *)&ev[4] = 0;
            *(ulong_t *)&ev[8] = moff;
            *(u32_t *)&ev[16] = 0;
            *(u32_t *)&ev[20] = msid | 0x80000000u;  /* bit31: 流被 fullcap 截断 */
            emit(BW_READ_FULL, ev, PAYLOAD);
        }
        return;
    }
    long take = n;
    if (take > (long)BW_FULL_PER_READ) take = (long)BW_FULL_PER_READ;
    if ((ulong_t)take > (ulong_t)fcap - slot->bytes)
        take = (long)((ulong_t)fcap - slot->bytes);
    ulong_t base = (pos >= 0) ? (ulong_t)pos : slot->off;
    u32_t sid = slot->gen;
    slot->off = base + (ulong_t)take;
    slot->bytes += (ulong_t)take;
    int hit_cap = 0;
    if (slot->bytes >= fcap && !slot->capped) { slot->capped = 1; hit_cap = 1; }
    ulong_t cap_off = slot->off;
    rs_lock_r(h);
    /* 在锁外批量读用户 buffer（256B 一次），切成 64B 块发 BW_READ_FULL */
    int blocks = 0;
    for (long off_in = 0; off_in < take; off_in += 256) {
        if (__atomic_load_n(&dbg_readfull, __ATOMIC_RELAXED) >= BW_FULL_GLOBAL_CAP) {
            __atomic_add_fetch(&dbg_readfull_cap, 1, __ATOMIC_RELAXED);
            break;
        }
        int chunk = (int)(take - off_in);
        if (chunk > 256) chunk = 256;
        char tmp[256];
        if (user_read_p(tmp, ubuf + off_in, (unsigned long)chunk) != 0) break;
        for (int bo = 0; bo < chunk; bo += 64) {
            int blen = chunk - bo;
            if (blen > 64) blen = 64;
            char ev[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) ev[i] = 0;
            for (int k = 0; k < blen; k++) ev[24 + k] = tmp[bo + k];
            *(int *)&ev[0] = fd;
            *(int *)&ev[4] = blen;
            *(ulong_t *)&ev[8] = base + (ulong_t)(off_in + bo);
            *(u32_t *)&ev[16] = (u32_t)blocks;
            *(u32_t *)&ev[20] = sid;   /* stream id: 同一 fd 复用换文件时递增 */
            emit(BW_READ_FULL, ev, PAYLOAD);
            __atomic_add_fetch(&dbg_readfull, 1, __ATOMIC_RELAXED);
            blocks++;
        }
    }
    if (hit_cap) {
        char ev[PAYLOAD];
        for (int i = 0; i < PAYLOAD; i++) ev[i] = 0;
        *(int *)&ev[0] = fd;
        *(int *)&ev[4] = 0;
        *(ulong_t *)&ev[8] = cap_off;
        *(u32_t *)&ev[16] = 0;
        *(u32_t *)&ev[20] = sid | 0x80000000u;   /* 正好达到 fullcap：立即发截断标记 */
        emit(BW_READ_FULL, ev, PAYLOAD);
    }
}

static void full_capture(u32_t pid, int fd, u32_t ph, const char *path, const char *ubuf, long n) {
    full_capture_ex(pid, fd, ph, path, ubuf, n, -1);
}
/* v7.10.0: readv/preadv/preadv2 全量内容流 —— 解析 iovec 数组逐段读用户 buffer */
static void full_capture_vec(u32_t pid, int fd, long ret, ulong_t iovp, int cnt, long long pos) {
    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED) || ret <= 0 || !user_read_p) return;
    char path[FD_PATH_LEN];
    path[0] = 0;
    fd_get(pid, fd, path, sizeof(path));
    if (!path[0] && fdpath_on) {
        if (fd_path_lookup(fd, path, (int)sizeof(path))) fd_cache_path(pid, fd, path);
    }
    if (!full_match(pid, path)) return;
    u32_t ph = full_path_hash(path);
    int isz = bw_hook_task_compat() ? 8 : 16;
    if (cnt > 16) cnt = 16;
    long left = ret;
    long long run = 0;
    ulong_t iov[2];
    for (int i = 0; i < cnt && left > 0; i++) {
        if (user_read_p(iov, (const void *)(iovp + (ulong_t)i * (ulong_t)isz), isz) != 0) break;
        ulong_t b, l;
        if (isz == 8) { b = iov[0] & 0xffffffffUL; l = (iov[0] >> 32) & 0xffffffffUL; }
        else { b = iov[0]; l = iov[1]; }
        if (!b || !l) continue;
        long take = (long)l;
        if (take > left) take = left;
        if (take > 65536) take = 65536;
        long long at = (pos >= 0) ? (pos + run) : -1;
        full_capture_ex(pid, fd, ph, path, (const char *)b, take, at);
        run += take;
        left -= take;
    }
}

/* ---------- 回调（供 ring.c / filter.c 使用）与诊断计数 ---------- */
static ulong_t dbg_openat = 0, dbg_copyfail = 0, dbg_magic = 0;
static ulong_t dbg_fdreg = 0, dbg_readhit = 0, dbg_readsample = 0;
static ulong_t dbg_pread_sample = 0;
static ulong_t dbg_pread_param = 0;
static ulong_t dbg_caller_cap = 0, dbg_pathret_cap = 0;
/* CALLER/STACK/PATH_RET caps now enforced in ring.c after uid+filter (R8) */

long bw_hook_getuid(void) { return getuid_p ? getuid_p() : 0; }
long bw_hook_getpid(void) { return getpid_p ? getpid_p() : 0; }
bw_ulong_t bw_hook_now(void) {
    bw_ulong_t cnt;
    asm volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    return cnt;
}
bw_u32_t bw_hook_cntfrq(void) {
    bw_ulong_t frq;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(frq));
    return (bw_u32_t)frq;
}
long bw_hook_copy_to_user(void *dst, const void *src, bw_ulong_t len) {
    return copy_to_user_p ? (long)copy_to_user_p(dst, src, len) : -1;
}
/* v7.0.4 Phase 3a: 用内核 fget+d_path 反查当前进程 fd 的真实路径（只读，不睡眠）。
 * struct file 的 f_path 偏移 16（4.19 arm64: union 16B 后紧跟 struct path）。 */
static int fd_path_lookup(int fd, char *out, int outlen) {
    if (!fdpath_on || !fget_p || !d_path_p || !fput_p || fd < 0) return 0;
    void *f = fget_p((unsigned int)fd);
    if (!f) { __atomic_add_fetch(&dbg_fdpath_miss, 1, __ATOMIC_RELAXED); return 0; }
    char buf[256];
    char *p = d_path_p((const char *)f + 16, buf, (int)sizeof(buf));
    fput_p(f);
    if (!p || (ulong_t)p >= (ulong_t)-4095UL) { __atomic_add_fetch(&dbg_fdpath_miss, 1, __ATOMIC_RELAXED); return 0; }
    int n = 0;
    while (p[n] && n < outlen - 1 && n < 255) { out[n] = p[n]; n++; }
    out[n] = 0;
    if (n > 0) { __atomic_add_fetch(&dbg_fdpath_hit, 1, __ATOMIC_RELAXED); return 1; }
    return 0;
}
void bw_hook_fd_path(u32_t pid, int fd, char *out, int outlen) { fd_get(pid, fd, out, outlen); }

/* stage_of(): 按 hook 组给事件分级，ctl0 stage=N 可零解钩降级 */
static bw_u16_t stage_of(u16_t type) {
    if (type >= 32 && type <= 34) return BW_STAGE_EXTRA;       /* SIGACTION/SIGALTSTACK/SCHEDAFF */
    if (type == 37 || type == 38) return BW_STAGE_EXTRA;     /* PRCTL/PERSON */
    if (type == BW_PROCVMWRITE || type == BW_STACK_EXT || type == BW_CONTENT_RANGE) return BW_STAGE_EXTRA;
    if (type >= 45 && type <= 54) return BW_STAGE_EXTRA;             /* v7.0.2 Phase 2 */
    if (type >= 55 && type <= 67) return BW_STAGE_EXTRA;             /* v7.0.3/7.0.4 内容流+数据面+FULL_META */
    if (type == 6 || type == 7 || type == 8 || type == 19 || type == 20 ||
        type == 21 || type == 17 || type == 31 || type == 42 || type == 29 || type == 16)
        return BW_STAGE_PROC;                                  /* 网络/进程/PTRACE/GETDENTS/CLOSE */
    return BW_STAGE_CORE;                                      /* 路径/信号/退出/CALLER/采样 */
}
static inline void emit(u16_t type, const char *data, int len) {
    bw_evt_put(type, data, len, stage_of(type));
}

void bw_hook_comm(char *out, int len) {
    for (int i = 0; i < len; i++) out[i] = 0;
    if (comm_off < 0) { if (len > 0) out[0] = '?'; return; }
    const char *c = (const char *)current + comm_off;
    for (int i = 0; i < len - 1; i++) {
        char ch = c[i];
        if (!ch) break;
        out[i] = ch;
    }
}
void bw_hook_fill_comm(struct bw_evt *e) { bw_hook_comm(e->comm, 16); }
/* v7.0.9: TIF_32BIT（arm64 4.19 = bit22）在 thread_info.flags；CONFIG_THREAD_INFO_IN_TASK=y
 * 时 thread_info 是 task_struct 首成员 → flags 在 current 偏移 0。 */
int bw_hook_task_compat(void) {
    unsigned long flags = *(volatile unsigned long *)current;
    return (int)((flags >> 22) & 1UL);
}

/* uid 门控：target_uid=0 沿用旧规则（路径类 uid>10000，信号类全记）；
 * target_uid=NNNN 只记目标 uid + 信号/退出类（保留"谁杀的"证据） */
int bw_hook_uid_wanted(u32_t uid, u16_t type) {
    int sig_or_exit = (type >= BW_SIG_FIRST && type <= BW_SIG_LAST) ||
                      type == BW_EXIT_GROUP || type == BW_EXIT || type == BW_LIFECYCLE;
    u32_t tu = bw_filter_uid();
    if (tu == BW_UID_SILENT) return 0;
    if (tu) return (uid == tu) || sig_or_exit;
    switch (type) {
    case BW_OPENAT: case BW_READLINKAT: case BW_FACCESSAT: case BW_FSTATAT:
    case BW_SOCKET: case BW_CONNECT: case BW_SENDTO: case BW_GETDENTS:
    case BW_STATX: case BW_READ: case BW_READS: case BW_CLOSE:
    case BW_READ_SAMPLE: case BW_PROC_READ: case BW_DIRENT: case BW_CALLER:
    case BW_MPROTECT: case BW_MMAP: case BW_IOCTL: case BW_FCNTL:
    case BW_BIND: case BW_GETSOCKOPT: case BW_ACCEPT4: case BW_SIGPROCMASK:
    case BW_WAIT4: case BW_PROCVMREAD: case BW_READ_FULL:
    case BW_PROCVMWRITE: case BW_CONTENT_RANGE:
    case BW_SENDMSG: case BW_RECVFROM: case BW_RECVMSG:
    case BW_READV: case BW_PREADV: case BW_PREADV2:
    case BW_SENDFILE: case BW_SPLICE: case BW_COPY_FILE_RANGE:
    case BW_GETSOCKNAME: case BW_GETPEERNAME: case BW_FULL_META:
        return uid > 10000;
    default:
        return 1;
    }
}

/* sr_throttle 4 路探测 + CAS 归属认领（修 v5.7.1 单槽 hash 碰撞串号） */
#define SR_PROBE 4
static int sr_slot(u32_t pid, int fd, int *created) {
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < SR_PROBE; i++) {
        unsigned int s = (h + i) & (FD_TABLE_N - 1);
        u32_t p = __atomic_load_n(&sr_pid[s], __ATOMIC_ACQUIRE);
        if (p == pid && __atomic_load_n(&sr_fd[s], __ATOMIC_RELAXED) == fd) return (int)s;
        if (p == 0) {
            u32_t exp = 0;
            if (__atomic_compare_exchange_n(&sr_pid[s], &exp, pid,
                                            0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                __atomic_store_n(&sr_fd[s], fd, __ATOMIC_RELAXED);
                __atomic_store_n(&sr_throttle[s], 0, __ATOMIC_RELAXED);
                if (created) *created = 1;
                return (int)s;
            }
            i--;   /* CAS 失败：重检本槽 */
        }
    }
    return -1;
}
static void sr_throttle_clear(void) {
    for (int i = 0; i < FD_TABLE_N; i++) {
        __atomic_store_n(&sr_throttle[i], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&sr_pid[i], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&sr_fd[i], 0, __ATOMIC_RELAXED);
    }
}
/* 被 sr_throttle 节流的未登记短读，x 显示真实次数而非放行数（v5.5.3 语义） */
u16_t bw_hook_disp_n(u16_t type, const char *data, int len, u16_t n, u32_t pid) {
    if (type == BW_READ && len == PAYLOAD && data && (u8_t)data[8] == 0) {
        int rdl, rfd;
        for (int z = 0; z < 4; z++) ((char *)&rdl)[z] = data[4 + z];
        if (rdl >= 1 && rdl <= 8) {
            for (int z = 0; z < 4; z++) ((char *)&rfd)[z] = data[z];
            int s = sr_slot(pid, rfd, 0);
            if (s >= 0) {
                u32_t real = __atomic_load_n(&sr_throttle[s], __ATOMIC_RELAXED);
                return real > 0xffffu ? 0xffffu : (u16_t)real;
            }
        }
    }
    return n;
}

/* data = 定长二进制 + 尾部 NUL 字符串 */
static void pack_str_event(char *d, const void *bin, int binlen, const char *s) {
    int i = 0;
    const char *b = (const char *)bin;
    for (; i < binlen && i < PAYLOAD - 1; i++) d[i] = b[i];
    if (s) {
        int j = 0;
        while (i < PAYLOAD - 1 && s[j]) { d[i++] = s[j++]; }
    }
    d[i] = 0;
}

/* ---------- 路径过滤 ---------- */
static const char *path_filter[] = {
    "/proc", "/sys", "/data/adb", "/data/local", "/su", "/sbin", "/system/bin/su",
    "magisk", "zygisk", "frida", "libhhh", "gum", "apatch", "xposed", "lsposed",
    "riru", "edxposed", "memfd", "tracerpid", "/dev/ptmx", "/sdcard", "/storage",
    "/data/data", "/data/user"
};
#define PF_N (sizeof(path_filter)/sizeof(path_filter[0]))
static int path_interesting(const char *p) {
    for (unsigned int i = 0; i < PF_N; i++) {
        const char *a = path_filter[i];
        int al = bbw_strlen(a);
        for (const char *b = p; *b; b++) {
            int k = 0;
            while (k < al && b[k] && b[k] == a[k]) k++;
            if (k == al) return 1;
        }
    }
    return 0;
}

/* 值得采样内容的 /proc 文件：反调试/反注入判决输入。
 * status->TracerPid/Dumpable, net/tcp->port, task/tid/comm->thread-name,
 * modules/maps/pagemap/mountinfo->injection traces. Whitelist only, avoid flood. */
static int proc_sample_wanted(const char *p) {
    static const char *wl[] = {
        "/proc/self/status", "/proc/thread-self/status", "/proc/self/task/",
        "/proc/self/stat", "/proc/self/comm", "/proc/self/cmdline",
        "/proc/net/tcp", "/proc/net/tcp6", "/proc/self/modules",
        "/proc/self/mountinfo", "/proc/self/pagemap", "/proc/self/maps"
    };
    for (unsigned int i = 0; i < sizeof(wl)/sizeof(wl[0]); i++) {
        const char *a = wl[i];
        int k = 0;
        while (a[k] && p[k] == a[k]) k++;
        if (a[k] == 0) return 1;   /* p 以 a 开头 */
    }
    return 0;
}
/* ptrace request 码解码（Android/bionic 常见值） */
static const char *ptrace_req_name(long r) {
    switch (r) {
    case 0: return "TRACEME"; case 1: return "PEEKTEXT"; case 2: return "PEEKDATA";
    case 3: return "PEEKUSR"; case 4: return "POKETEXT"; case 5: return "POKEDATA";
    case 6: return "POKEUSR"; case 7: return "CONT"; case 8: return "KILL";
    case 9: return "SINGLESTEP"; case 12: return "ATTACH"; case 13: return "DETACH";
    case 14: return "GETREGS"; case 15: return "SETREGS"; case 16: return "GETFPREGS";
    case 17: return "SETFPREGS"; case 19: return "GETSIGINFO"; case 20: return "SETSIGINFO";
    case 24: return "GETREGSET"; case 25: return "SETREGSET"; case 32: return "SETOPTIONS";
    default: return "?";
    }
}

/* ---------- 读取通道 ---------- */
#define BW_DUMP_PATH  "/data/local/tmp/.kpmmondump"
#define BW_PEEK_PATH  "/data/local/tmp/.kpmmonpeek"
struct ch_fd { u32_t pid; int fd; u32_t gen; int mode; };  /* mode: 1=drain 2=peek */
static struct ch_fd ch_fds[8];
/* R2: destructive drain only uid 0; shell uid 1000/2000 gets read-only peek */
static int uid_can_drain(void) {
    long u = getuid_p ? getuid_p() : 9999;
    return u == 0;
}
static int uid_can_peek(void) {
    long u = getuid_p ? getuid_p() : 9999;
    return u == 0 || u == 2000 || u == 1000;
}
static int path_eq(const char *p, const char *lit) {
    while (*lit && *p && *lit == *p) { lit++; p++; }
    return *lit == 0 && *p == 0;
}

/* ---------- syscall 钩子 ---------- */
/* v5.7: 给路径类 syscall 附用户态调用者 pc/lr（pt_regs 现成，只读）。
 * 只在 /proc/ 路径发，避免全量路径刷屏；payload: tag(4)|pad(4)|pc(8)|lr(8)|path(64)。 */
static int path_is_proc(const char *p) {
    const char *pre = "/proc/";
    int i = 0;
    if (!p) return 0;
    while (pre[i]) { if (p[i] != pre[i]) return 0; i++; }
    return 1;
}
/* v5.7.1 4.4 适配：sys_* 是直参函数，hook 帧里没有 pt_regs 槽，改用 KP 导出的
 * _task_pt_reg(current) 从内核栈取帧。仅 4.4 分支调用；4.19 仍走 fargs->arg0。
 * nr = 该 hook 对应的 arm64 syscall 号，用 x8==nr + pc/sp/pstate 校验候选帧，
 * 兼容 KP pt_regs_offset 未探测时按版本估算的偏差。 */
struct pt_regs;
extern struct pt_regs *_task_pt_reg(struct task_struct *task);
static ulong_t pt_regs_44(int nr) {
    struct pt_regs *base = _task_pt_reg(current);
    if (!base) return 0;
    static const long delta[] = { 0, -0x10, 0x10, -0x20, 0x20, -0x30, 0x30 };
    ulong_t cand = 0;
    for (unsigned int i = 0; i < sizeof(delta) / sizeof(delta[0]); i++) {
        ulong_t b = (ulong_t)base + delta[i];
        ulong_t pc = *(ulong_t *)(b + 0x100);
        ulong_t sp = *(ulong_t *)(b + 0xF8);
        ulong_t ps = *(ulong_t *)(b + 0x108);
        if (!pc || pc >= 0x800000000000UL) continue;   /* 用户态 pc */
        if (!sp || sp >= 0x800000000000UL) continue;   /* 用户态 sp */
        ulong_t mode = ps & 0x1f;
        if (mode == 0) { if (ps & 0x3ff) continue; }              /* AArch64 EL0t */
        else if (mode == 0x10) { if (ps & 0x3df) continue; }      /* AArch32 USR（允许 T 位） */
        else continue;
        if (nr > 0 && *(ulong_t *)(b + 0x40) == (ulong_t)nr) return b;  /* x8 = syscall nr */
        if (!cand) cand = b;
    }
    return cand;
}
/* arm64 通用 syscall 号（仅用于 4.4 pt_regs 帧校验） */
#define NR_OPENAT 56
#define NR_GETDENTS64 61
#define NR_KILL 129
#define NR_TKILL 130
#define NR_TGKILL 131
#define NR_SIGQUEUEINFO 138
#define NR_TGSIGQUEUEINFO 240

/* F1: bounded user call-chain, FP-chain first then bounded SP-scan fallback
 * (user space often builds with -fomit-frame-pointer, leaving FP chain empty).
 * All user reads are nofault, outside any lock; <=7 frames; marked in d[81]. */
#define BW_STACK_CAP 256u
static ulong_t dbg_stack_cap = 0;
static ulong_t stack_norm_addr(ulong_t c) {
    if (c < 0x100000000UL) {           /* v7.0.7: 32 位 ARM/Thumb 返回地址（bit0=Thumb） */
        if (c & 1UL) c &= ~1UL;
        if (c < 0x10000UL || (c & 1UL)) return 0;   /* 任意 2B 对齐（ARM32 4B / Thumb 2B） */
        return c;
    }
    if ((c & 3UL) != 0) return 0;      /* aarch64 指令 4B 对齐 */
    return c;
}
static int stack_code_like(ulong_t c, ulong_t pc, ulong_t sp) {
    (void)pc;
    if (c < 0x10000UL || c >= 0x800000000000UL) return 0;
    /* 代码段横跨多个 1TB VA 桶(本机 0x762..0x77f)，不能按 pc>>40 过滤；
     * 改为排除距当前 sp 1MB 内的栈/堆邻域指针（Android 线程栈常见 1MB）。 */
    ulong_t diff = c > sp ? c - sp : sp - c;
    return diff > 0x100000UL;
}
static void fp_stack_emit(u16_t tag, ulong_t pc, ulong_t lr, ulong_t fp, ulong_t sp, u32_t pid) {
    if (!user_read_p) return;
    ulong_t frames[17];
    int n = 0;
    ulong_t cur = fp;
    /* v7.11.0: FP 主链最多 17 帧（7 在 STACK，余下走 STACK_EXT 续帧事件） */
    while (n < 17 && cur >= 0x10000UL && cur < 0x800000000000UL) {
        ulong_t pair[2];
        if (user_read_p(pair, (const void *)cur, 16) != 0) break;
        ulong_t next_fp = pair[0], ret_pc = pair[1];
        ulong_t nret = stack_norm_addr(ret_pc);
        if (nret && stack_code_like(nret, pc, sp)) frames[n++] = nret;
        if (!next_fp || next_fp <= cur || next_fp >= 0x800000000000UL) break;
        cur = next_fp;
    }
    int mode = 0;
    /* SP-scan 不再只在 FP<2 触发：FP 链不足 7 帧就用栈扫描补齐（合并去重） */
    if (n < 7 && sp >= 0x10000UL && sp < 0x800000000000UL) {
        mode = 1;
        ulong_t words[8];
        for (int blk = 0; blk < 32 && n < 17; blk++) {
            if (user_read_p(words, (const void *)(sp + blk * 64), 64) != 0) break;
            for (int w = 0; w < 8 && n < 17; w++) {
                ulong_t c = stack_norm_addr(words[w]);
                if (!c || !stack_code_like(c, pc, sp)) continue;
                if (c == pc || c == lr) continue;
                int dup = 0;
                for (int j = 0; j < n; j++) if (frames[j] == c) { dup = 1; break; }
                if (!dup) frames[n++] = c;
            }
        }
    }
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)tag;
    *(u32_t *)&d[4] = pid;
    *(ulong_t *)&d[8] = pc;
    *(ulong_t *)&d[16] = lr;
    int pn = n < 7 ? n : 7;
    for (int i = 0; i < pn; i++) *(ulong_t *)&d[24 + i * 8] = frames[i];
    d[80] = (char)pn;
    d[81] = (char)mode;
    emit(BW_STACK, d, PAYLOAD);
    if (n > 7) {
        char e[PAYLOAD];
        for (int i = 0; i < PAYLOAD; i++) e[i] = 0;
        *(int *)&e[0] = (int)tag;
        *(u32_t *)&e[4] = (u32_t)(n - 7);
        for (int i = 0; i < 10 && 7 + i < n; i++) *(ulong_t *)&e[8 + i * 8] = frames[7 + i];
        emit(BW_STACK_EXT, e, PAYLOAD);
    }
}

static void caller_evt(int tag, const char *path, void *f, int nr) {
    /* cap enforced in ring.c (R8) */
    ulong_t regs;
    if (regs_mode) {
        regs = ((hook_fargs8_t *)f)->arg0;
        if (!regs || regs < 0xffff000000000000UL) return;
    } else {
        regs = pt_regs_44(nr);
        if (!regs) return;
    }
    ulong_t pc = *(ulong_t *)((char *)regs + 0x100);
    ulong_t lr = *(ulong_t *)((char *)regs + 0xF0);
    ulong_t fp = *(ulong_t *)((char *)regs + 0xE8);
    ulong_t sp = *(ulong_t *)((char *)regs + 0xF8);
    /* v7.0.7: 32 位 compat 任务 pt_regs 里 x29/x30/sp 字段为空，AArch32 的
     * r11(fp)/r13(sp)/r14(lr) 存在 regs[11/13/14] */
    if ((sp == 0 || sp >= 0x100000000UL) && pc && pc < 0x100000000UL) {
        ulong_t *rr = (ulong_t *)regs;
        fp = rr[11];
        sp = rr[13];
        lr = rr[14];
    }
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = tag;
    *(ulong_t *)&d[8] = pc;
    *(ulong_t *)&d[16] = lr;
    int k = 24;
    for (int i = 0; path && path[i] && k < PAYLOAD - 1; i++) d[k++] = path[i];
    dbg_caller_cap++;
    emit(BW_CALLER, d, PAYLOAD);
    fp_stack_emit(tag, pc, lr, fp, sp, getpid_p ? (u32_t)getpid_p() : 0);
}
static void on_openat(hook_fargs4_t *a, void *ud) {
    (void)ud;
    dbg_openat++;
    a->local.data1 = 0;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) { dbg_copyfail++; return; }
    b[95] = 0;
    int interesting = path_interesting(b);
    if (interesting) emit(BW_OPENAT, b, 0);
    /* v6.0: CALLER 扩面到全部 interesting 路径（只记 pc/lr，不读用户 buffer） */
    if (interesting) caller_evt(BW_OPENAT, b, a, NR_OPENAT);
    /* 路径打包进 local.data2..data7（48B）给 after hook 登记 fd->path */
    {
        char *p = (char *)&a->local.data2;
        for (int i = 0; i < 48; i++) p[i] = 0;
        for (int i = 0; i < 47 && b[i]; i++) p[i] = b[i];
    }
    if (path_eq(b, BW_DUMP_PATH) && uid_can_drain()) { dbg_magic++; a->local.data1 = 1; }
    else if (path_eq(b, BW_PEEK_PATH) && uid_can_peek()) { dbg_magic++; a->local.data1 = 2; }
}
static void on_openat_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    long fd = (long)a->ret;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    char path[48];
    const char *p = (const char *)&a->local.data2;
    int k = 0;
    while (k < 47 && p[k]) { path[k] = p[k]; k++; }
    path[k] = 0;
    if (fd < 0) {
        /* v6.0: 失败的 interesting openat 记 PATH_RET（ret=-2 ENOENT / -13 EACCES），
         * 与 faccessat/statx 的命中判定拼成完整检测面清单；独立 cap 防洪水。 */
        if (path[0] && path_interesting(path)) {
            char d[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
            *(int *)&d[0] = BW_OPENAT;
            *(long *)&d[4] = fd;
            int j = 16;
            for (int i = 0; path[i] && j < PAYLOAD - 1; i++) d[j++] = path[i];
            dbg_pathret_cap++;
            emit(BW_PATH_RET, d, PAYLOAD);
        }
        return;
    }
    if (path[0]) { fd_put(pid, (int)fd, path); dbg_fdreg++; }
    if (a->local.data1 == 0) return;
    u32_t gen = bw_reset_gen();
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].pid == pid && ch_fds[i].fd == fd) {
            ch_fds[i].gen = gen; ch_fds[i].mode = (int)a->local.data1; return;
        }
    }
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd == -1) {
            ch_fds[i].pid = pid; ch_fds[i].fd = fd;
            ch_fds[i].gen = gen; ch_fds[i].mode = (int)a->local.data1;
            return;
        }
    }
}

/* v7.0.4: full=1 过滤判定（path 为 proc 白名单/interesting，且满足 fullpid/fullpath 过滤） */
static int full_match(u32_t pid, const char *path) {
    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED)) return 0;
    if (!path || !path[0]) return 0;
    if (!(proc_sample_wanted(path) || path_interesting(path))) return 0;
    u32_t fp = __atomic_load_n(&full_pid, __ATOMIC_RELAXED);
    if (fp && fp != pid) return 0;
    const char *sub = full_path_sub;
    if (__atomic_load_n(&full_sub_on, __ATOMIC_ACQUIRE)) {
        int found = 0;
        for (int i = 0; path[i] && !found; i++) {
            int j = 0;
            while (sub[j] && path[i + j] == sub[j]) j++;
            if (!sub[j]) found = 1;
        }
        if (!found) return 0;
    }
    return 1;
}

static void on_read(hook_fargs3_t *a, void *ud) {
    (void)ud;
    a->local.data0 = 0;   /* PROC_READ after 采样标志，before 无条件清零 */
    int fd = (int)sysarg(a, 0);
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int slot = -1;
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd >= 0 && ch_fds[i].pid == pid && ch_fds[i].fd == fd &&
            ch_fds[i].gen == bw_reset_gen()) { slot = i; break; }
    }
    if (slot < 0) {
        /* v4.9.2 无锁快速返回：采样已熔断的 fd 零开销跳过 */
        if (fd_skip_read(pid, fd)) return;
        /* 普通文件读取：fd->路径 + 请求长度（去重后 ×N） */
        u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
        if (bw_hook_uid_wanted(uid, BW_READ) || bw_hook_uid_wanted(uid, BW_READS)) {
            char path[FD_PATH_LEN];
            ulong_t reads = 0;
            u32_t nsamp = 0, done = 0;
            int last_len = -1;
            int rdlen = (int)sysarg(a, 2);
            fd_note_read(pid, fd, &reads, &nsamp, rdlen, &done, &last_len,
                         path, sizeof(path));
            /* v7.0.4 Phase 3a: 表里没有的 fd（模块加载前打开/私有 fd）用 fget+d_path 反查 */
            int looked = 0;
            if (path[0] == 0 && fdpath_on) {
                fd_path_lookup(fd, path, (int)sizeof(path));
                looked = path[0] != 0;
            }
            if (looked) fd_cache_path(pid, fd, path);   /* v7.0.6: d_path 结果缓存回 fd 表 */
            /* v5.5 修复：未登记路径 fd 的重复短读单独节流。
             * fd_note_read 找不到条目 → reads=0/last_len=-1，原条件
             * last_len(-1) != rdlen 恒真，每次 read 都发事件→洪水熔断。
             * 判定：path 为空(未登记) && len<=8 → 无锁原子计数，每 256 次放行 1 次。
             * 已登记 fd（path 非空）和 type26 采样路径完全不动。 */
            int do_emit = (reads == 1 || last_len != rdlen || (reads & 255) == 0);
            if (do_emit && path[0] == 0 && rdlen >= 1 && rdlen <= 8) {
                int created = 0;
                int sh = sr_slot(pid, fd, &created);
                if (sh >= 0) {
                    u32_t sc = __atomic_add_fetch(&sr_throttle[sh], 1, __ATOMIC_RELAXED);
                    (void)created;
                    if (((sc - 1) & SR_THROTTLE_MASK) != 0) do_emit = 0;  /* 首次+每256次放行 1 条 */
                }
            }
            if (do_emit) {
                char d[PAYLOAD];
                for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
                *(int *)&d[0] = fd;
                *(int *)&d[4] = rdlen;
                for (int i = 0; i < PAYLOAD - 8 && path[i]; i++) d[8 + i] = path[i];
                emit(BW_READ, d, PAYLOAD);
            }

            /* /proc/self/maps 连续 64B 块采样（上限 2048 条） */
            int maps_match = 0;
            {
                const char *want = "/proc/self/maps";
                int eq = 1;
                for (int i = 0; want[i]; i++)
                    if (path[i] != want[i]) { eq = 0; break; }
                if (eq && path[15] == 0) {
                    maps_match = 1;
                    char s[PAYLOAD];
                    for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
                    ulong_t start = 0;
                    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED) && !done &&
                        fd_acc_sample(pid, fd, (const void *)sysarg(a, 1),
                                      (int)sysarg(a, 2), s + 16, &start, 2048)) {
                        *(int *)&s[0] = fd;
                        *(int *)&s[4] = (int)sysarg(a, 2);
                        *(ulong_t *)&s[8] = start;
                        emit(BW_READS, s, PAYLOAD);
                    }
                }
            }
            /* v4.8.0 通用短读采样：所有 len<=8 的 read（典型逐字节扫特征），
             * 不依赖路径（覆盖 fd 未登记路径的情况，如私有 fd / 加载前打开的 fd）。
             * 排除 maps fd（它走 type 25，避免两个采样抢同一 acc 缓冲）。
             * 总量 cap 512 条防挤爆 ring；每条 64B 连续块，格式同 MAPS_SAMPLE。 */
            if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED) &&
                !maps_match && dbg_readsample < BW_READ_SAMPLE_CAP) {
                int len = (int)sysarg(a, 2);
                if (len >= 1 && len <= 8) {
                    char s[PAYLOAD];
                    for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
                    ulong_t start = 0;
                    if (rs_sample(pid, fd, (const void *)sysarg(a, 1),
                                  len, s + 16, &start, BW_READ_SAMPLE_CAP)) {
                        *(int *)&s[0] = fd;
                        *(int *)&s[4] = len;
                        *(ulong_t *)&s[8] = start;
                        emit(BW_READ_SAMPLE, s, PAYLOAD);
                        dbg_readsample++;
                    }
                }
            }
            /* v5.0 PROC_READ: 白名单 /proc 文件（status/net/tcp/task 等）在 after 采样
             * 读到的真实内容。maps 已有滞后采样，走上面 type25，这里排除。 */
            int fm = full_match(pid, path);
            if (fm ||
                (!__atomic_load_n(&full_on, __ATOMIC_RELAXED) && !maps_match && proc_sample_wanted(path))) {
                a->local.data0 = (ulong_t)sysarg(a, 1);  /* buf 指针 */
                /* v7.0.6: data1 低32=fd，bits32..62=完整路径哈希（区分超长路径），bit63=full 过滤命中 */
                u32_t ph = full_path_hash(path);
                a->local.data1 = (ulong_t)(u32_t)fd | ((ulong_t)ph << 32) |
                                 (fm ? ((ulong_t)1 << 63) : 0);
                /* path 拷进 local.data2..7 (48B) 给 after 带出 */
                char *pp = (char *)&a->local.data2;
                for (int i = 0; i < 48; i++) pp[i] = 0;
                for (int i = 0; i < 47 && path[i]; i++) pp[i] = path[i];
            }
        }
        return;
    }
    dbg_readhit++;
    ulong_t count = sysarg(a, 2);
    char *ubuf = (char *)sysarg(a, 1);
    if (!ubuf || !count || !copy_to_user_p) { a->skip_origin = 1; a->ret = 0; return; }
    ulong_t copied = 0;
    bw_ulong_t ring_drops = 0;
    copied = bw_ring_drain(ubuf, count, ch_fds[slot].mode == 2 ? 1 : 0, &ring_drops);
    /* drain 全局按 seq 消费；peek 每次 open 只出一份快照，随后 EOF */
    if (copied == 0 && ch_fds[slot].mode != 2) ch_fds[slot].fd = -1;
    if (copied > 0 && ch_fds[slot].mode == 2) ch_fds[slot].fd = -1;
    a->skip_origin = 1;
    a->ret = copied;
    char info[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) info[i] = 0;
    *(int *)&info[0] = fd;
    *(int *)&info[4] = (int)(copied / EVT_SZ);
    emit(BW_READCH, info, 8);
}

/* v5.0 PROC_READ after: read 返回后采样用户缓冲真实内容。
 * before 已把 buf/fd/path 存进 local；after 里 ret = 实际读取字节数。
 * 逐字节读 /proc/self/status 等时，每次 ret=1 且 buf[0] 是本次写入的真实字节，
 * 累加 64 次成连续 64B（TracerPid 行 / 端口行 / 线程名都这样逐字节读出）。 */
static void on_read_after(hook_fargs3_t *a, void *ud) {
    (void)ud;
    if (!a->local.data0) return;              /* before 未标记，跳过 */
    long n = (long)a->ret;
    if (n <= 0 || !user_read_p) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int fd = (int)(u32_t)a->local.data1;
    u32_t ph = (u32_t)((a->local.data1 >> 32) & 0x7fffffffu);
    int fm = (int)(a->local.data1 >> 63);
    const char *pp = (const char *)&a->local.data2;  /* path 前 7 字符 */
    /* v7.0.4/7.0.6: full=1 为独占内容模式（fullpath=/fullpid=/fullcap= 过滤），
     * 不再发旧的 PROC_READ/采样事件，避免同一份内容重复入库。 */
    if (__atomic_load_n(&full_on, __ATOMIC_RELAXED)) {
        if (fm) {
            /* v7.10.0: FULL_META 用 fd 表里的完整路径（>47 字符不再截断）；
             * 只有哈希一致时才采用，避免 fd 复用竞态错配 */
            char fpath[FD_PATH_LEN];
            const char *mp = pp;
            fpath[0] = 0;
            fd_get(pid, fd, fpath, sizeof(fpath));
            if (fpath[0] && full_path_hash(fpath) == ph) mp = fpath;
            full_capture(pid, fd, ph, mp, (const char *)a->local.data0, n);
        }
        return;
    }

    /* v5.0 #1 修复：大块 read（如 read(fd,buf,4096) 读整个 status/net/tcp）
     * 不再只取前 64B——按 64B 分块发出，最多 4 块（256B，覆盖 TracerPid/
     * 端口行）。重复内容由 evt_put 的 dedup 合并，块偏移写 off 字段。
     * 这是 PROC_READ 一直零命中的根因：真实 app 是大块读，旧逻辑只采前 64B
     * 且逐字节累加，TracerPid 在 64B 之后永远读不到。 */
    if (n >= 64) {
        int blocks = (int)(n / 64);
        if (blocks > 4) blocks = 4;
        for (int b = 0; b < blocks; b++) {
            char s[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
            if (user_read_p(s + 24, (const char *)a->local.data0 + b * 64, 64) != 0)
                continue;
            *(int *)&s[0] = fd;
            *(int *)&s[4] = 64;
            *(ulong_t *)&s[8] = (ulong_t)(b * 64);   /* 块偏移 */
            for (int i = 0; i < 7 && pp[i]; i++) s[16 + i] = pp[i];
            emit(BW_PROC_READ, s, PAYLOAD);
        }
        return;
    }

    /* 小 read（逐字节/短读）：保留跨调用累加，64 次成连续 64B */
    ulong_t off = 0;  /* sample sequence no. */
    char s[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
    if (rs_sample(pid, fd, (const void *)a->local.data0,
                  (int)n, s + 24, &off, BW_PROC_SAMPLE_CAP)) {
        *(int *)&s[0] = fd;
        *(int *)&s[4] = (int)n;
        *(ulong_t *)&s[8] = off;
        for (int i = 0; i < 7 && pp[i]; i++) s[16 + i] = pp[i];
        emit(BW_PROC_READ, s, PAYLOAD);
    }
}

static void on_close(hook_fargs1_t *a, void *ud) {
    (void)ud;
    int fd = (int)sysarg(a, 0);
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    char d[PAYLOAD], path[FD_PATH_LEN];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    fd_get(pid, fd, path, sizeof(path));
    pack_str_event(d, &fd, 4, path);
    emit(BW_CLOSE, d, PAYLOAD);
    fd_del(pid, fd);
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].pid == pid && ch_fds[i].fd == fd) { ch_fds[i].fd = -1; ch_fds[i].pid = 0; }
    }
}
static void on_exit(hook_fargs1_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    emit(BW_EXIT, d, 4);
}
static void path_ret_before(hook_local_t *local, int which, const char *b) {
    /* which = BW_* 事件类型；路径存 local.data2..7 (48B) 供 after 带出 */
    local->data0 = (ulong_t)which;
    char *p = (char *)&local->data2;
    for (int i = 0; i < 48; i++) p[i] = 0;
    for (int i = 0; i < 47 && b[i]; i++) p[i] = b[i];
}
static void path_ret_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    if (!a->local.data0) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)a->local.data0;       /* 原 syscall 类型 */
    *(long *)&d[4] = (long)a->ret;             /* 返回值：0=命中/存在, -ENOENT=不存在 */
    const char *p = (const char *)&a->local.data2;
    for (int i = 0; i < 60 && p[i]; i++) d[16 + i] = p[i];   /* v5.5.5: path 前 12B → 60B（修复 /proc/32429/ 截断） */
    if ((int)a->local.data0 == BW_STATX)                    /* v5.5.5: statx mask 从 d[30] 挪到 d[12]，给长路径让位 */
        *(int *)&d[12] = (int)a->local.data1;
    emit(BW_PATH_RET, d, PAYLOAD);
}

static void on_statx(hook_fargs5_t *a, void *ud) {
    (void)ud;
    a->local.data0 = 0;   /* 无条件清零，防 after 误触发（skill 坑） */
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0;
    if (path_interesting(b)) {
        emit(BW_STATX, b, 0);
        path_ret_before(&a->local, BW_STATX, b);
        a->local.data1 = sysarg(a, 2);   /* statx mask → after 带出 */
        caller_evt(BW_STATX, b, a, 0);
    }
}
static void on_connect(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    if (user_read_p && sysarg(a, 1))
        user_read_p(d, (const void *)sysarg(a, 1), 16);
    *(int *)&d[16] = (int)sysarg(a, 0);
    emit(BW_CONNECT, d, 20);
}
static void on_sendto(hook_fargs6_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 2);
    *(int *)&d[8] = (int)sysarg(a, 3);
    emit(BW_SENDTO, d, 12);
}
static void on_getdents(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 2);
    emit(BW_GETDENTS, d, 8);
    {
        char gp[64];
        u32_t gpid = getpid_p ? (u32_t)getpid_p() : 0;
        fd_get(gpid, (int)sysarg(a, 0), gp, sizeof(gp));
        if (path_interesting(gp)) caller_evt(BW_GETDENTS, gp, a, NR_GETDENTS64);
    }
    a->local.data0 = (ulong_t)sysarg(a, 1);   /* dirent buf，after 用 */
    a->local.data1 = (ulong_t)sysarg(a, 0);   /* fd */
}
/* getdents64 after: 解析用户 dirent 缓冲的 d_name，采样目录项名。
 * linux_dirent64 布局: d_ino(8) d_off(8) d_reclen(2) d_type(1) d_name[]。
 * 壳枚举 /proc/self/task、/proc/self/fd 找 frida 线程名/注入器 fd 走这里。 */
static void on_getdents_after(hook_fargs3_t *a, void *ud) {
    (void)ud;
    long n = (long)a->ret;
    if (n <= 0 || !a->local.data0 || !user_read_p) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int fd = (int)a->local.data1;
    u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
    if (!bw_hook_uid_wanted(uid, BW_DIRENT)) return;
    char *buf = (char *)a->local.data0;
    long pos = 0;
    long lim = n < 65536 ? n : 65536;   /* v6.0 G9: 单次有界 64KB / 128 dirent */
    int entries = 0;
    while (pos + 19 <= lim && entries < 128) {
        unsigned short reclen = 0;
        if (user_read_p(&reclen, buf + pos + 16, 2) != 0) break;
        if (reclen < 19 || pos + reclen > lim) break;
        char name[32];
        for (int i = 0; i < 31; i++) name[i] = 0;
        user_read_p(name, buf + pos + 19, 31);  /* d_name */
        entries++;
        if (name[0]) {
            char d[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
            *(int *)&d[0] = fd;
            *(int *)&d[4] = (int)pid;
            for (int i = 0; i < 40 && name[i]; i++) d[8 + i] = name[i];
            emit(BW_DIRENT, d, PAYLOAD);
        }
        pos += reclen;
    }
}
static void on_readlinkat(hook_fargs4_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { emit(BW_READLINKAT, b, 0); path_ret_before(&a->local, BW_READLINKAT, b); caller_evt(BW_READLINKAT, b, a, 0); }
}
static void on_faccessat(hook_fargs3_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { emit(BW_FACCESSAT, b, 0); path_ret_before(&a->local, BW_FACCESSAT, b); caller_evt(BW_FACCESSAT, b, a, 0); }
}
static void on_fstatat(hook_fargs4_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { emit(BW_FSTATAT, b, 0); path_ret_before(&a->local, BW_FSTATAT, b); caller_evt(BW_FSTATAT, b, a, 0); }
}
static void on_execve(hook_fargs3_t *a, void *ud) {
    (void)ud; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 0), 95) <= 0) return;
    b[95] = 0; emit(BW_EXECVE, b, 0);
}
/* v7.10.0: execveat(dirfd, pathname, argv, envp, flags) —— path 在 arg1 */
static void on_execveat(hook_fargs5_t *a, void *ud) {
    (void)ud; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; emit(BW_EXECVE, b, 0);
}
static void on_socket(hook_fargs3_t *a, void *ud) {
    (void)ud; char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 1);
    *(int *)&d[8] = (int)sysarg(a, 2);
    emit(BW_SOCKET, d, 12);
}
/* ===== v5.1 新增：自杀前置准备 / 反调试拓扑 / 完整性校验读 =====
 * 全部只记 syscall 参数、不 nofault 读用户 buffer——避免内容采样洪水，
 * 保证与"只监视不干扰、不影响设备"的初衷一致。 */
static void on_sigaction(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* rt_sigaction(int sig, const struct sigaction *act, ..., size_t sigsetsize)
     * 只记 sig + act 指针是否为 NULL（非 NULL=安装 handler，自杀/崩溃前置准备） */
    *(int *)&d[0] = (int)sysarg(a, 0);              /* signum */
    *(ulong_t *)&d[8] = sysarg(a, 1);               /* act 指针（0=仅查询） */
    emit(BW_SIGACTION, d, 16);
}
static void on_sigaltstack(hook_fargs2_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* sigaltstack(const stack_t *ss, stack_t *old_ss) — 只记 ss 指针
     * xcrash 装备用信号栈会调这里；ss!=0 = 启用 */
    *(ulong_t *)&d[0] = sysarg(a, 0);               /* ss 指针 */
    emit(BW_SIGALTSTACK, d, 8);
}
static void on_schedaff(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* sched_getaffinity(pid, len, mask) — 只记 pid + len（CPU 位图长度）
     * 反调试/反模拟器常查 CPU 拓扑判断是否跑在特定环境 */
    *(int *)&d[0] = (int)sysarg(a, 0);              /* pid */
    *(int *)&d[4] = (int)sysarg(a, 1);              /* cpusetsize */
    emit(BW_SCHEDAFF, d, 8);
}
static void on_pread(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* pread64(fd, buf, count, offset) — 记 fd/count/offset 参数 */
    int fd = (int)sysarg(a, 0);
    long off = (long)sysarg(a, 3);
    *(int *)&d[0] = fd;
    *(int *)&d[4] = (int)sysarg(a, 2);   /* count */
    *(long *)&d[8] = off;                /* offset */
    if (dbg_pread_param < BW_PREAD_PARAM_CAP) {
        emit(BW_PREAD, d, 16);
        dbg_pread_param++;
    }
    /* after 采样：存 buf 指针 + offset + fd 到 local（skill 铁律：before 无条件写全） */
    a->local.data0 = sysarg(a, 1);       /* buf 指针 */
    a->local.data1 = (ulong_t)fd;
    a->local.data2 = (ulong_t)off;
}
/* pread after: v5.1 大块定点读采样（so/APK 完整性校验）。
 * 一次性大块分块（不像 read 走跨调用累加），独立 cap 256，不碰 rs_table。 */
static void on_pread_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    if (!a->local.data0 || !user_read_p) return;
    long n = (long)a->ret;
    if (n < 64) return;   /* 只对大块读采样，短读无侦察价值 */
    if (dbg_pread_sample >= BW_PREAD_SAMPLE_CAP) return;
    int fd = (int)a->local.data1;
    long base_off = (long)a->local.data2;
    int blocks = (int)(n / 64);
    if (blocks > 4) blocks = 4;
    for (int b = 0; b < blocks; b++) {
        if (dbg_pread_sample >= BW_PREAD_SAMPLE_CAP) break;
        char s[PAYLOAD];
        for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
        if (user_read_p(s + 24, (const char *)a->local.data0 + b * 64, 64) != 0)
            continue;
        *(int *)&s[0] = fd;
        *(int *)&s[4] = 64;
        *(long *)&s[8] = base_off + b * 64;   /* 真实文件偏移 */
        emit(BW_PREAD_SAMPLE, s, PAYLOAD);
        dbg_pread_sample++;
    }
}

/* ===== v5.4: prctl / personality / kcmp —— 壳改自身状态/查环境的检测面 =====
 * 三者都是"壳反向探测自己有没有被调试/注入"的 syscall，正是监控初衷要的。
 * 全部只读寄存器参数（sysarg），零 nofault 读、零 fargs arg 修改。
 * 共用 cap 256 + evt_put 内 fuse_ok + uid 门控，继承 v5.2.0 全部防卡死防线。 */

/* prctl(int option, unsigned long arg2, arg3, arg4, arg5) — 5 参
 * 只记 option@0 + arg2@8 + arg3@16（PR_SET_DUMPABLE 的 0/1、PR_SET_SECCOMP 的 mode
 * 都在 arg2；PR_SET_NAME 的 name 是用户指针，只记指针值不读内容）。 */
static ulong_t dbg_prctl_noise = 0;

/* v6.0.16: bionic 每次进程启动发 ~150 次 PR_SET_VMA(0x53564d41) 给匿名映射
 * 打名字，属纯内存管理噪声，与反调试无关；只保留反调试/注入相关 option，
 * 从源头消除 ring 与 cap 洪水（配合 2048 槽 + 高水位优先 admitted）。 */
static int bw_prctl_interesting(int opt) {
    switch (opt) {
    case 1: case 2:             /* PR_SET/GET_PDEATHSIG */
    case 3: case 4:             /* PR_GET/SET_DUMPABLE */
    case 15: case 16:           /* PR_SET/GET_NAME */
    case 21: case 22:           /* PR_GET/SET_SECCOMP */
    case 35:                    /* PR_SET_MM */
    case 38: case 39:           /* PR_SET/GET_NO_NEW_PRIVS */
    case 40:                    /* PR_GET_TID_ADDRESS */
    case 55: case 56:           /* PR_SET/GET_TAGGED_ADDR_CTRL */
    case 0x59616d61:            /* PR_SET_PTRACER */
        return 1;
    default:
        return 0;
    }
}

static void on_prctl(hook_fargs5_t *a, void *ud) {
    (void)ud;
    int opt = (int)sysarg(a, 0);
    if (!bw_prctl_interesting(opt)) {
        __atomic_add_fetch(&dbg_prctl_noise, 1, __ATOMIC_RELAXED);
        return;
    }
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = opt;                            /* option */
    *(ulong_t *)&d[8] = sysarg(a, 1);               /* arg2 */
    *(ulong_t *)&d[16] = sysarg(a, 2);              /* arg3 */
    emit(BW_PRCTL, d, 24);
}

/* personality(unsigned int personality) — 1 参
 * ADDR_NO_RANDOMIZE(0x0040000) = 反 ASLR；ADDR_COMPAT_LAYOUT = 反布局随机化。 */
static void on_personality(hook_fargs1_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);              /* personality 值 */
    emit(BW_PERSONALITY, d, 8);
}

#define CLONE_THREAD 0x10000
static void on_clone(hook_fargs5_t *a, void *ud) {
    (void)ud;
    ulong_t flags = sysarg(a, 0);
    a->local.data0 = flags;   /* after 用 */
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    if (flags & CLONE_THREAD) {
        *(ulong_t *)&d[0] = flags;
        emit(BW_CLONE_THREAD, d, 8);
        return;
    }
    *(ulong_t *)&d[0] = flags;
    emit(BW_CLONE_PROC, d, 8);
}
/* F2: clone 返回子 pid/tid + 父 pid/tid + flags，重建进程/线程树与代际 */
static void on_clone_after(hook_fargs5_t *a, void *ud) {
    (void)ud;
    long child = (long)a->ret;
    if (child <= 0) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)child;
    *(int *)&d[4] = (int)(getpid_p ? getpid_p() : 0);
    *(ulong_t *)&d[8] = a->local.data0;
    emit(BW_CLONE_RET, d, 16);
}
/* F5: mincore(addr, len, vec) — VMA 隐藏后的地址间隙探测 */
static void on_mincore(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(ulong_t *)&d[0] = sysarg(a, 0);
    *(ulong_t *)&d[8] = sysarg(a, 1);
    emit(BW_MINCORE, d, 16);
}
/* F5: pidfd_send_signal(pidfd, sig, info, flags) — kill 家族外的第二条致命信号路径 */
static void on_pidfd_send_signal(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 1);
    *(int *)&d[8] = (int)sysarg(a, 3);
    emit(BW_PIDFD_SIGNAL, d, 12);
}
static void on_ptrace(hook_fargs4_t *a, void *ud) {
    (void)ud; char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    long req = (long)sysarg(a, 0), tpid = (long)sysarg(a, 1);
    *(int *)&d[0] = (int)req;
    *(int *)&d[4] = (int)tpid;
    /* d[8..] 放 "REQ=name" 标签 */
    const char *nm = ptrace_req_name(req);
    int k = 8;
    const char *tag = "REQ=";
    for (int i = 0; tag[i] && k < PAYLOAD-1; i++) d[k++] = tag[i];
    for (int i = 0; nm[i] && k < PAYLOAD-1; i++) d[k++] = nm[i];
    d[k] = 0;
    emit(BW_PTRACE, d, PAYLOAD);
    a->local.data0 = (ulong_t)req;    /* after 用 */
}
/* ptrace after: v5.0 #2 — 只记 TRACEME(0) 的返回值（进程内反调试自检）。
 * 滤掉 xcrash dumper 的 GETFPREGS/PEEKTEXT/SETFPREGS 等崩溃取证噪声——
 * 那些是「进程已崩→dumper 起来 dump」的结果，不是检测信号，且淹没有效事件。 */
static void on_ptrace_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    long req = (long)a->local.data0;
    if (req != 0) return;                      /* 只保留 TRACEME */
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)req;                  /* request */
    *(long *)&d[4] = (long)a->ret;             /* 返回值 */
    const char *nm = ptrace_req_name(req);
    int k = 12;
    for (int i = 0; nm[i] && k < PAYLOAD-1; i++) d[k++] = nm[i];
    d[k] = 0;
    emit(BW_PTRACE_RET, d, PAYLOAD);
}
/* v5.5.4: 信号类事件附用户态调用栈寄存器（pc/lr/fp/sp），用于 KILL_SITE 调用者回溯。
 * arm64 struct pt_regs: regs[31]@0x00..0xF7 | sp@0xF8 | pc@0x100 | pstate@0x108。
 *   pc = +0x100  svc/kill 返回地址
 *   lr = +0xF0   x30, bl/blr 的下一条 → 直接调用者（减指令长度即调用点）
 *   fp = +0xE8   x29, AArch64 帧指针 → 可沿 [fp]/[fp+8] 回溯更上层（本次不解引用）
 *   sp = +0xF8   用户栈顶（供离线核对）
 * 纯读内核 pt_regs 现成寄存器值：零 nofault_read、零用户 buffer、零锁、零账本变化。
 * KILL 类原有 sig_cap=256 硬上限，payload 16B→44B，最大 11KB，零流量增量。 */
struct kill_site { ulong_t pc, lr, fp, sp; };
static struct kill_site kill_regs(void *f, int nr) {
    struct kill_site k = {0, 0, 0, 0};
    ulong_t regs;
    if (regs_mode) {
        regs = ((hook_fargs8_t *)f)->arg0;
        if (!regs || regs < 0xffff000000000000UL) return k;
    } else {
        regs = pt_regs_44(nr);
        if (!regs) return k;
    }
    k.pc = *(ulong_t *)((char *)regs + 0x100);
    k.lr = *(ulong_t *)((char *)regs + 0xF0);
    k.fp = *(ulong_t *)((char *)regs + 0xE8);
    k.sp = *(ulong_t *)((char *)regs + 0xF8);
    return k;
}
static void sig_evt(u16_t type, long pid, long tid, ulong_t sig, struct kill_site k) {
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)pid;
    *(int *)&d[4] = (int)tid;
    *(int *)&d[8] = (int)sig;
    *(ulong_t *)&d[12] = k.pc;
    *(ulong_t *)&d[20] = k.lr;
    *(ulong_t *)&d[28] = k.fp;
    *(ulong_t *)&d[36] = k.sp;
    /* v5.2: 信号类绕过 uid 门控(全 uid 记)，是洪水大头。前 256 条完整保留
     * (谁杀了目标/自杀信号的证据)，超额重复脉冲在入口就丢，不进锁+hash。 */
    emit(type, d, 44);   /* v5.5.4: pc/lr/fp/sp 四寄存器 (12+32=44B) */
    fp_stack_emit(type, k.pc, k.lr, k.fp, k.sp, getpid_p ? (u32_t)getpid_p() : 0);
}
static void on_kill(hook_fargs2_t *a, void *ud) { (void)ud; sig_evt(BW_KILL, (long)sysarg(a, 0), 0, sysarg(a, 1), kill_regs(a, NR_KILL)); }
static void on_tgkill(hook_fargs3_t *a, void *ud) { (void)ud; sig_evt(BW_TGKILL, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2), kill_regs(a, NR_TGKILL)); }
static void on_tkill(hook_fargs2_t *a, void *ud) { (void)ud; sig_evt(BW_TKILL, (long)sysarg(a, 0), 0, sysarg(a, 1), kill_regs(a, NR_TKILL)); }
static void on_exit_group(hook_fargs1_t *a, void *ud) {
    (void)ud; char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    emit(BW_EXIT_GROUP, d, 4);
}
static void on_sigqueueinfo(hook_fargs3_t *a, void *ud) { (void)ud; sig_evt(BW_SIGQUEUE, (long)sysarg(a, 0), 0, sysarg(a, 1), kill_regs(a, NR_SIGQUEUEINFO)); }
static void on_tgsigqueueinfo(hook_fargs4_t *a, void *ud) { (void)ud; sig_evt(BW_TGSIGQUEUE, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2), kill_regs(a, NR_TGSIGQUEUEINFO)); }

/* ---------- 安装/卸载/控制 ---------- */
struct hook_ent { const char *sym; int nargs; void *before; void *after; void *addr; int active; int fp_nr; int optional; int nr; int extra; };
/* v7.0.4 Phase 2: 纯参数事件，不读用户 buffer，固定 88B 载荷 (u64 槽位) */
static void emit_u64s(u16_t type, const ulong_t *v, int n) {
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    for (int i = 0; i < n && i * 8 + 8 <= PAYLOAD; i++)
        *(ulong_t *)&d[i * 8] = v[i];
    emit(type, d, PAYLOAD);
}
static void on_mprotect(hook_fargs4_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_MPROTECT, v, 3);
}
static void on_mmap(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[6] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2),
                     sysarg(a, 3), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_MMAP, v, 6);
    if (__atomic_load_n(&full_on, __ATOMIC_RELAXED)) {
        int fd = (int)sysarg(a, 4);
        a->local.data0 = (ulong_t)(u32_t)fd;
        a->local.data1 = sysarg(a, 5);    /* file offset */
        a->local.data2 = sysarg(a, 1);    /* length */
        a->local.data3 = 4;
    }
}
static void on_mmap_after(hook_fargs6_t *a, void *ud) {
    (void)ud;
    long r = (long)a->ret;
    if (r <= 0 || (ulong_t)r >= 0x800000000000UL) return;   /* 失败返回 -errno */
    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED)) return;
    int fd = (int)(u32_t)a->local.data0;
    if (fd < 0) return;
    long long off = (long long)a->local.data1;
    long long len = (long long)a->local.data2;
    content_range_emit(getpid_p ? (u32_t)getpid_p() : 0, fd, 4, off, len);
}
static void on_ioctl(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_IOCTL, v, 3);
}
static void on_fcntl(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_FCNTL, v, 3);
}
static void on_bind(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_BIND, v, 3);
}
static void on_getsockopt(hook_fargs5_t *a, void *ud) {
    (void)ud;
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2), sysarg(a, 4) };
    emit_u64s(BW_GETSOCKOPT, v, 4);
}
static void on_accept4(hook_fargs4_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 2), sysarg(a, 3) };
    emit_u64s(BW_ACCEPT4, v, 3);
}
static void on_sigprocmask(hook_fargs4_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_SIGPROCMASK, v, 3);
}
static void on_wait4(hook_fargs4_t *a, void *ud) {
    (void)ud;
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2), sysarg(a, 3) };
    emit_u64s(BW_WAIT4, v, 4);
}
static void on_procvmread(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 2), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_PROCVMREAD, v, 4);
}
static void on_procvmwrite(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 2), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_PROCVMWRITE, v, 4);
}
/* v7.0.4 Phase 3c: 数据面/向量 IO 钩子（纯参数，不读用户 buffer） */
static void on_sendmsg(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_SENDMSG, v, 3);
}
static void on_recvmsg(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_RECVMSG, v, 3);
}
static void on_recvfrom(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[6] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2),
                     sysarg(a, 3), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_RECVFROM, v, 6);
}
static void on_readv(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_READV, v, 3);
    a->local.data0 = sysarg(a, 1);              /* iov 指针（after 全量内容流用） */
    a->local.data1 = (ulong_t)(u32_t)sysarg(a, 0);  /* fd */
    a->local.data2 = sysarg(a, 2);              /* iovcnt */
    a->local.data3 = (ulong_t)-1;               /* 无显式 offset → 顺序 */
}
static void on_preadv(hook_fargs4_t *a, void *ud) {
    (void)ud;
    /* v7.10.0: 内核 4.19 sys_preadv 是 5 参 (fd,vec,vlen,pos_l,pos_h)（pos_from_hilo） */
    ulong_t pos = sysarg(a, 3) | (sysarg(a, 4) << 32);
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2), pos };
    emit_u64s(BW_PREADV, v, 4);
    a->local.data0 = sysarg(a, 1);
    a->local.data1 = (ulong_t)(u32_t)sysarg(a, 0);
    a->local.data2 = sysarg(a, 2);
    a->local.data3 = pos;
}
static void on_preadv2(hook_fargs5_t *a, void *ud) {
    (void)ud;
    /* sys_preadv2 是 6 参 (fd,vec,vlen,pos_l,pos_h,flags) */
    ulong_t pos = sysarg(a, 3) | (sysarg(a, 4) << 32);
    ulong_t v[5] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2), pos, sysarg(a, 5) };
    emit_u64s(BW_PREADV2, v, 5);
    a->local.data0 = sysarg(a, 1);
    a->local.data1 = (ulong_t)(u32_t)sysarg(a, 0);
    a->local.data2 = sysarg(a, 2);
    a->local.data3 = pos;
}
static void on_vec_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED)) return;
    if (!a->local.data0) return;
    int fd = (int)(u32_t)a->local.data1;
    long long pos = (long long)a->local.data3;
    if (pos < 0) pos = -1;
    full_capture_vec(getpid_p ? (u32_t)getpid_p() : 0, fd, (long)a->ret,
                     a->local.data0, (int)a->local.data2, pos);
}
/* v7.11.0: 无用户 buffer 的内容范围（sendfile/splice/copy_file_range/mmap）：
 * 钩子上下文不能睡眠（不能 kernel_read），只发路径/offset/len 元数据，
 * 由宿主（可睡眠）用 dd 抓取内容后注入 READ_FULL 流。 */
static int fd_file_pos(int fd, long long *pos) {
    if (!fget_p || !fput_p || fd < 0) return 0;
    void *f = fget_p((unsigned int)fd);
    if (!f) return 0;
    /* 4.19 arm64 struct file.f_pos 偏移 0x80（BTF 核对：kebab-419-detached.btf） */
    *pos = *(volatile long long *)((char *)f + 0x80);
    fput_p(f);
    return 1;
}
static void content_range_emit(u32_t pid, int fd, int op, long long off, long long len) {
    if (!__atomic_load_n(&full_on, __ATOMIC_RELAXED) || len <= 0) return;
    char path[FD_PATH_LEN];
    path[0] = 0;
    fd_get(pid, fd, path, sizeof(path));
    if (!path[0] && fdpath_on && fd_path_lookup(fd, path, (int)sizeof(path)))
        fd_cache_path(pid, fd, path);
    if (!full_match(pid, path)) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = fd;
    *(int *)&d[4] = op;
    *(ulong_t *)&d[8] = (ulong_t)off;
    *(ulong_t *)&d[16] = (ulong_t)len;
    for (int i = 0; i < 63 && path[i]; i++) d[24 + i] = path[i];
    emit(BW_CONTENT_RANGE, d, PAYLOAD);
}
static void on_sendfile(hook_fargs4_t *a, void *ud) {
    (void)ud;
    ulong_t v[4] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2), sysarg(a, 3) };
    emit_u64s(BW_SENDFILE, v, 4);
    if (__atomic_load_n(&full_on, __ATOMIC_RELAXED)) {
        int in_fd = (int)sysarg(a, 1);
        ulong_t optr = sysarg(a, 2);
        long long start = -1;
        if (optr) { ulong_t sv = 0; if (user_read_p(&sv, (const void *)optr, 8) == 0) start = (long long)sv; }
        if (start < 0) fd_file_pos(in_fd, &start);
        a->local.data0 = (ulong_t)(u32_t)in_fd;
        a->local.data1 = (ulong_t)start;
        a->local.data2 = 1;
    }
}
static void on_range_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    long n = (long)a->ret;
    if (n <= 0 || !__atomic_load_n(&full_on, __ATOMIC_RELAXED)) return;
    int fd = (int)(u32_t)a->local.data0;
    long long start = (long long)a->local.data1;
    int op = (int)a->local.data2;
    content_range_emit(getpid_p ? (u32_t)getpid_p() : 0, fd, op, start, n);
}
static void on_splice(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[6] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2),
                     sysarg(a, 3), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_SPLICE, v, 6);
    if (__atomic_load_n(&full_on, __ATOMIC_RELAXED)) {
        int in_fd = (int)sysarg(a, 0);
        ulong_t optr = sysarg(a, 1);
        long long start = -1;
        if (optr) { ulong_t sv = 0; if (user_read_p(&sv, (const void *)optr, 8) == 0) start = (long long)sv; }
        if (start < 0) fd_file_pos(in_fd, &start);
        a->local.data0 = (ulong_t)(u32_t)in_fd;
        a->local.data1 = (ulong_t)start;
        a->local.data2 = 2;
    }
}
static void on_copy_file_range(hook_fargs6_t *a, void *ud) {
    (void)ud;
    ulong_t v[6] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2),
                     sysarg(a, 3), sysarg(a, 4), sysarg(a, 5) };
    emit_u64s(BW_COPY_FILE_RANGE, v, 6);
    if (__atomic_load_n(&full_on, __ATOMIC_RELAXED)) {
        int in_fd = (int)sysarg(a, 0);
        ulong_t optr = sysarg(a, 1);
        long long start = -1;
        if (optr) { ulong_t sv = 0; if (user_read_p(&sv, (const void *)optr, 8) == 0) start = (long long)sv; }
        if (start < 0) fd_file_pos(in_fd, &start);
        a->local.data0 = (ulong_t)(u32_t)in_fd;
        a->local.data1 = (ulong_t)start;
        a->local.data2 = 3;
    }
}
static void on_getsockname(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_GETSOCKNAME, v, 3);
}
static void on_getpeername(hook_fargs3_t *a, void *ud) {
    (void)ud;
    ulong_t v[3] = { sysarg(a, 0), sysarg(a, 1), sysarg(a, 2) };
    emit_u64s(BW_GETPEERNAME, v, 3);
}
/* v7.0.7 P2: 32 位 AArch32 compat 钩子（复用同类型事件/解码器）。
 * arm64 的 compat 表大部分条目复用 native __arm64_sys_*，已由既有钩子覆盖；
 * 这里补 AArch32 专用包装（openat/execve/fcntl/ioctl/getsockopt/readv/preadv/
 * preadv2/ptrace/newfstatat/process_vm_readv/mmap2），符号缺失时 optional 跳过。 */
/* v7.0.9: 旧 AArch32 open(path, flags, mode)（3 参，无 dirfd）→ 复用 OPENAT 事件与 after 登记 */
static void on_c_open(hook_fargs3_t *a, void *ud) {
    (void)ud;
    if (!__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) return;
    dbg_openat++;
    a->local.data1 = 0;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 0), 95) <= 0) { dbg_copyfail++; return; }
    b[95] = 0;
    int interesting = path_interesting(b);
    if (interesting) emit(BW_OPENAT, b, 0);
    if (interesting) caller_evt(BW_OPENAT, b, a, NR_OPENAT);
    {
        char *p = (char *)&a->local.data2;
        for (int i = 0; i < 48; i++) p[i] = 0;
        for (int i = 0; i < 47 && b[i]; i++) p[i] = b[i];
    }
    if (path_eq(b, BW_DUMP_PATH) && uid_can_drain()) { dbg_magic++; a->local.data1 = 1; }
    else if (path_eq(b, BW_PEEK_PATH) && uid_can_peek()) { dbg_magic++; a->local.data1 = 2; }
}
static void on_c_openat_after(hook_fargs4_t *a, void *ud) {
    if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) on_openat_after(a, ud);
}
/* v7.0.9: AArch32 getdents（旧 linux_dirent: ino4@0 off4@4 reclen2@8 name@10） */
static void on_c_getdents(hook_fargs3_t *a, void *ud) {
    (void)ud;
    if (!__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 2);
    emit(BW_GETDENTS, d, 8);
    {
        char gp[64];
        u32_t gpid = getpid_p ? (u32_t)getpid_p() : 0;
        fd_get(gpid, (int)sysarg(a, 0), gp, sizeof(gp));
        if (path_interesting(gp)) caller_evt(BW_GETDENTS, gp, a, NR_GETDENTS64);
    }
    a->local.data0 = (ulong_t)sysarg(a, 1);
    a->local.data1 = (ulong_t)sysarg(a, 0);
}
static void on_c_getdents_after(hook_fargs3_t *a, void *ud) {
    (void)ud;
    if (!__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) return;
    long n = (long)a->ret;
    if (n <= 0 || !a->local.data0 || !user_read_p) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int fd = (int)a->local.data1;
    u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
    if (!bw_hook_uid_wanted(uid, BW_DIRENT)) return;
    char *buf = (char *)a->local.data0;
    long pos = 0;
    long lim = n < 65536 ? n : 65536;
    int entries = 0;
    while (pos + 10 <= lim && entries < 128) {
        unsigned short reclen = 0;
        if (user_read_p(&reclen, buf + pos + 8, 2) != 0) break;
        if (reclen < 10 || pos + reclen > lim) break;
        char name[32];
        for (int i = 0; i < 31; i++) name[i] = 0;
        user_read_p(name, buf + pos + 10, 31);   /* compat d_name */
        entries++;
        if (name[0]) {
            char d[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
            *(int *)&d[0] = fd;
            *(int *)&d[4] = (int)pid;
            for (int i = 0; i < 40 && name[i]; i++) d[8 + i] = name[i];
            emit(BW_DIRENT, d, PAYLOAD);
        }
        pos += reclen;
    }
}
#define COMPAT_GUARD(h, body) do { if (!__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) return; body; } while (0)
static void on_c_openat(hook_fargs4_t *a, void *ud) { COMPAT_GUARD(a, on_openat(a, ud)); }
static void on_c_execve(hook_fargs3_t *a, void *ud) { COMPAT_GUARD(a, on_execve(a, ud)); }
static void on_c_execveat(hook_fargs5_t *a, void *ud) { if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) on_execveat(a, ud); }
static void on_c_fcntl(hook_fargs3_t *a, void *ud) { COMPAT_GUARD(a, on_fcntl(a, ud)); }
static void on_c_ioctl(hook_fargs3_t *a, void *ud) { COMPAT_GUARD(a, on_ioctl(a, ud)); }
static void on_c_getsockopt(hook_fargs5_t *a, void *ud) { COMPAT_GUARD(a, on_getsockopt(a, ud)); }
static void on_c_readv(hook_fargs3_t *a, void *ud) { COMPAT_GUARD(a, on_readv(a, ud)); }
static void on_c_preadv(hook_fargs4_t *a, void *ud) { COMPAT_GUARD(a, on_preadv(a, ud)); }
static void on_c_preadv2(hook_fargs5_t *a, void *ud) { COMPAT_GUARD(a, on_preadv2(a, ud)); }
static void on_c_procvmread(hook_fargs6_t *a, void *ud) { COMPAT_GUARD(a, on_procvmread(a, ud)); }
static void on_c_procvmwrite(hook_fargs6_t *a, void *ud) { COMPAT_GUARD(a, on_procvmwrite(a, ud)); }
/* aarch32 pread64: fd, buf, count, pos_lo, pos_hi（5 参，64 位 offset 拆两个 32 位寄存器） */
static void on_c_vec_after(hook_fargs4_t *a, void *ud) {
    if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) on_vec_after(a, ud);
}
static void on_c_pread64_after(hook_fargs4_t *a, void *ud) {
    if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) on_pread_after(a, ud);
}
static void on_c_pread64(hook_fargs5_t *a, void *ud) {
    (void)ud;
    if (!__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    int fd = (int)sysarg(a, 0);
    /* AAPCS/EABI: 64 位 offset 为第 4 个参数，须偶寄存器对齐 → r4:r5（r3 为填充） */
    ulong_t off = sysarg(a, 4) | (sysarg(a, 5) << 32);
    *(int *)&d[0] = fd;
    *(int *)&d[4] = (int)sysarg(a, 2);
    *(ulong_t *)&d[8] = off;
    if (dbg_pread_param < BW_PREAD_PARAM_CAP) {
        emit(BW_PREAD, d, 16);
        dbg_pread_param++;
    }
    a->local.data0 = sysarg(a, 1);
    a->local.data1 = (ulong_t)fd;
    a->local.data2 = off;
}
static void on_c_ptrace(hook_fargs4_t *a, void *ud) { COMPAT_GUARD(a, on_ptrace(a, ud)); }
static void on_c_ptrace_after(hook_fargs4_t *a, void *ud) { if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) on_ptrace_after(a, ud); }
static void on_c_fstatat(hook_fargs4_t *a, void *ud) { COMPAT_GUARD(a, on_fstatat(a, ud)); }
static void on_c_path_ret_after(hook_fargs4_t *a, void *ud) { if (__atomic_load_n(&compat_on, __ATOMIC_RELAXED)) path_ret_after(a, ud); }
static void on_c_mmap(hook_fargs6_t *a, void *ud) { COMPAT_GUARD(a, on_mmap(a, ud)); }
static struct hook_ent ents[] = {
    {"sys_openat", 4, on_openat, on_openat_after, 0, 0, 0, 0, 56},
    {"sys_read", 3, on_read, on_read_after, 0, 0, 0, 0, 63},
    {"sys_close", 1, on_close, 0, 0, 0, 0, 0, 57},
    {"sys_exit", 1, on_exit, 0, 0, 0, 0, 0, 93},
    {"sys_statx", 5, on_statx, path_ret_after, 0, 0, 0, 0, 291},
    {"sys_connect", 3, on_connect, 0, 0, 0, 0, 0, 203},
    {"sys_sendto", 6, on_sendto, 0, 0, 0, 0, 0, 206},
    {"sys_getdents64", 3, on_getdents, on_getdents_after, 0, 0, 0, 0, 61},
    {"sys_readlinkat", 4, on_readlinkat, path_ret_after, 0, 0, 0, 0, 78},
    {"sys_faccessat", 3, on_faccessat, path_ret_after, 0, 0, 0, 0, 48},
    {"sys_newfstatat", 4, on_fstatat, path_ret_after, 0, 0, 0, 0, 79},
    {"sys_execve", 3, on_execve, 0, 0, 0, 0, 0, 221},
    {"sys_execveat", 5, on_execveat, 0, 0, 0, 0, 0, 281},
    {"sys_socket", 3, on_socket, 0, 0, 0, 0, 0, 198},
    {"sys_clone", 5, on_clone, on_clone_after, 0, 0, 0, 0, 220},
    {"sys_ptrace", 4, on_ptrace, on_ptrace_after, 0, 0, 0, 0, 117},
    {"sys_kill", 2, on_kill, 0, 0, 0, 0, 0, 129},
    {"sys_tgkill", 3, on_tgkill, 0, 0, 0, 0, 0, 131},
    {"sys_tkill", 2, on_tkill, 0, 0, 0, 0, 0, 130},
    {"sys_exit_group", 1, on_exit_group, 0, 0, 0, 0, 0, 94},
    {"sys_rt_sigqueueinfo", 3, on_sigqueueinfo, 0, 0, 0, 0, 0, 138},
    {"sys_rt_tgsigqueueinfo", 4, on_tgsigqueueinfo, 0, 0, 0, 0, 0, 240},
    {"sys_rt_sigaction", 4, on_sigaction, 0, 0, 0, 0, 0, 134, 1},
    {"sys_sigaltstack", 2, on_sigaltstack, 0, 0, 0, 0, 0, 132, 1},
    {"sys_sched_getaffinity", 3, on_schedaff, 0, 0, 0, 0, 0, 123, 1},
    {"sys_pread64", 4, on_pread, on_pread_after, 0, 0, 0, 0, 67},
    {"sys_prctl", 5, on_prctl, 0, 0, 0, 0, 0, 167, 1},
    {"sys_personality", 1, on_personality, 0, 0, 0, 0, 0, 92, 1},
    {"sys_mincore", 3, on_mincore, 0, 0, 0, 232, 0, 232},
    {"sys_pidfd_send_signal", 4, on_pidfd_send_signal, 0, 0, 0, 424, 0, 424},
    {"sys_mprotect", 3, on_mprotect, 0, 0, 0, 226, 0, 226, 1},
    {"sys_mmap", 6, on_mmap, on_mmap_after, 0, 0, 0, 0, 222, 1},
    {"sys_ioctl", 3, on_ioctl, 0, 0, 0, 29, 0, 29, 1},
    {"sys_fcntl", 3, on_fcntl, 0, 0, 0, 25, 0, 25, 1},
    {"sys_bind", 3, on_bind, 0, 0, 0, 200, 0, 200, 1},
    {"sys_getsockopt", 5, on_getsockopt, 0, 0, 0, 209, 0, 209, 1},
    {"sys_accept4", 4, on_accept4, 0, 0, 0, 242, 0, 242, 1},
    {"sys_rt_sigprocmask", 4, on_sigprocmask, 0, 0, 0, 135, 0, 135, 1},
    {"sys_wait4", 4, on_wait4, 0, 0, 0, 260, 0, 260, 1},
    {"sys_process_vm_readv", 6, on_procvmread, 0, 0, 0, 270, 0, 270, 1},
    {"sys_process_vm_writev", 6, on_procvmwrite, 0, 0, 0, 0, 0, 271, 1},
    {"sys_sendmsg", 3, on_sendmsg, 0, 0, 0, 211, 0, 211, 1},
    {"sys_recvfrom", 6, on_recvfrom, 0, 0, 0, 207, 0, 207, 1},
    {"sys_recvmsg", 3, on_recvmsg, 0, 0, 0, 212, 0, 212, 1},
    {"sys_readv", 3, on_readv, on_vec_after, 0, 0, 0, 0, 65, 1},
    {"sys_preadv", 5, on_preadv, on_vec_after, 0, 0, 0, 0, 69, 1},
    {"sys_preadv2", 6, on_preadv2, on_vec_after, 0, 0, 0, 0, 286, 1},
    {"sys_sendfile", 4, on_sendfile, on_range_after, 0, 0, 0, 0, 71, 1},
    {"sys_splice", 6, on_splice, on_range_after, 0, 0, 0, 0, 76, 1},
    {"sys_copy_file_range", 6, on_copy_file_range, on_range_after, 0, 0, 0, 0, 285, 1},
    {"sys_getsockname", 3, on_getsockname, 0, 0, 0, 204, 0, 204, 1},
    {"sys_getpeername", 3, on_getpeername, 0, 0, 0, 205, 0, 205, 1},
    /* v7.0.7 P2: 32 位 compat 专用包装（optional，缺失则跳过） */
    {"__arm64_compat_sys_openat", 4, on_c_openat, on_c_openat_after, 0, 0, 0, 1, 56},
    {"__arm64_compat_sys_open", 3, on_c_open, on_c_openat_after, 0, 0, 0, 1, 5},
    {"__arm64_compat_sys_getdents", 3, on_c_getdents, on_c_getdents_after, 0, 0, 0, 1, 141},
    {"__arm64_compat_sys_execve", 3, on_c_execve, 0, 0, 0, 0, 1, 221},
    {"__arm64_compat_sys_execveat", 5, on_c_execveat, 0, 0, 0, 0, 1, 281},
    {"__arm64_compat_sys_fcntl", 3, on_c_fcntl, 0, 0, 0, 0, 1, 25, 1},
    {"__arm64_compat_sys_fcntl64", 3, on_c_fcntl, 0, 0, 0, 0, 1, 25, 1},
    {"__arm64_compat_sys_ioctl", 3, on_c_ioctl, 0, 0, 0, 0, 1, 29, 1},
    {"__arm64_compat_sys_getsockopt", 5, on_c_getsockopt, 0, 0, 0, 0, 1, 209, 1},
    {"__arm64_compat_sys_readv", 3, on_c_readv, on_c_vec_after, 0, 0, 0, 1, 65, 1},
    {"__arm64_compat_sys_preadv", 5, on_c_preadv, on_c_vec_after, 0, 0, 0, 1, 69, 1},
    {"__arm64_compat_sys_preadv2", 6, on_c_preadv2, on_c_vec_after, 0, 0, 0, 1, 286, 1},
    {"__arm64_compat_sys_process_vm_readv", 6, on_c_procvmread, 0, 0, 0, 0, 1, 270, 1},
    {"__arm64_compat_sys_process_vm_writev", 6, on_c_procvmwrite, 0, 0, 0, 0, 1, 271, 1},
    {"__arm64_compat_sys_ptrace", 4, on_c_ptrace, on_c_ptrace_after, 0, 0, 0, 1, 117, 1},
    {"__arm64_compat_sys_newfstatat", 4, on_c_fstatat, on_c_path_ret_after, 0, 0, 0, 1, 79},
    {"__arm64_compat_sys_aarch32_mmap2", 6, on_c_mmap, 0, 0, 0, 0, 1, 222, 1},
    {"__arm64_compat_sys_aarch32_pread64", 5, on_c_pread64, on_c_pread64_after, 0, 0, 0, 1, 67, 1},
};
#define ENT_N (sizeof(ents)/sizeof(ents[0]))

static void ring_clear(void) {
    bw_ring_reset();     /* per-CPU ring/dedup/seq + fuse/freeze/stop_reason 全部归零 */
    dbg_readsample = 0;
    dbg_pread_sample = 0;
    __atomic_store_n(&dbg_prctl_noise, 0, __ATOMIC_RELAXED);
    dbg_pread_param = 0;
    dbg_caller_cap = 0;
    dbg_pathret_cap = 0;
    dbg_stack_cap = 0;
    dbg_fd_evict = 0;
    sr_throttle_clear();
    for (int i = 0; i < 8; i++) {
        ch_fds[i].pid = 0; ch_fds[i].fd = -1; ch_fds[i].gen = 0; ch_fds[i].mode = 0;
    }
    fd_table_clear();
    rs_table_clear();
    full_table_clear();
    __atomic_store_n(&dbg_readfull, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&dbg_readfull_cap, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&hstream_meta_emitted, 0, __ATOMIC_RELAXED);
}

static int arg_eq(const char *a, const char *prefix, int plen) {
    for (int i = 0; i < plen; i++) if (a[i] != prefix[i]) return 0;
    return 1;
}

static int extra_hooks_on = 1;
static int extra_hooks_active(void) {
    int n = 0;
    for (int i = 0; i < (int)ENT_N; i++) if (ents[i].extra && ents[i].active) n++;
    return n;
}
/* v7.0.9: ctl0 extra=0 解钩 EXTRA 类 syscall 钩子（降低这些 syscall 开销），extra=1 重新挂钩。
 * 只动 EXTRA 组；CORE/PROC 组始终在线。 */
static int extra_toggle_busy = 0;
static int set_extra_hooks(int on, char *out, int outlen) {
    int changed = 0, hired = 0;
    on = on ? 1 : 0;
    if (__atomic_exchange_n(&extra_toggle_busy, 1, __ATOMIC_ACQ_REL)) {
        pr_info("[KPMMON] extra toggle busy, skipped");
        if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
        return -1;
    }
    if (extra_hooks_on == on) {
        __atomic_store_n(&extra_toggle_busy, 0, __ATOMIC_RELEASE);
        if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
        return 0;
    }
    for (int i = 0; i < (int)ENT_N; i++) {
        if (!ents[i].extra || !ents[i].addr) continue;
        if (on) {
            if (ents[i].active) continue;
            hook_err_t err;
            if (!regs_mode && ents[i].fp_nr)
                err = hook_syscalln(ents[i].fp_nr, ents[i].nargs, ents[i].before, ents[i].after, 0);
            else {
                int argno = regs_mode ? 1 : ents[i].nargs;
                err = hook_wrap(ents[i].addr, argno, ents[i].before, ents[i].after, 0);
            }
            if (!err) { ents[i].active = 1; hired++; }
            else pr_info("[KPMMON] rehook fail %s err=%d", ents[i].sym, (int)err);
        } else {
            if (!ents[i].active) continue;
            if (!regs_mode && ents[i].fp_nr)
                unhook_syscalln(ents[i].fp_nr, ents[i].before, ents[i].after);
            else
                unhook(ents[i].addr);
            ents[i].active = 0; changed++;
        }
    }
    extra_hooks_on = on;
    __atomic_store_n(&extra_toggle_busy, 0, __ATOMIC_RELEASE);
    pr_info("[KPMMON] extra=%d unhooked=%d rehooked=%d", on, changed, hired);
    if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
    return 0;
}
void bbw_ctl(const char *args, char *out, int outlen) {
    if (args && *args) {
        if (arg_eq(args, "comm=", 5) || arg_eq(args, "pid=", 4) ||
            arg_eq(args, "path=", 5) || arg_eq(args, "sig=", 4) ||
            arg_eq(args, "sig_from=", 9) || arg_eq(args, "sig_to=", 7) ||
            arg_eq(args, "fltclear", 8)) {
            bw_filter_ctl(args);
        } else if (arg_eq(args, "clear", 5)) {
            ring_clear();
            pr_info("[KPMMON] ring cleared");
        } else if (arg_eq(args, "uid=", 4)) {
            u32_t u = 0;
            const char *q = args + 4;
            while (*q >= '0' && *q <= '9') { u = u * 10 + (u32_t)(*q - '0'); q++; }
            bw_filter_set_uid(u);
            bw_fuse_reset();
            pr_info("[KPMMON] ARM uid=%u commit_budget=%u raw_cap=%u",
                    u, BW_ARM_MAX_COMMIT, BW_ARM_MAX_RAW);
        } else if (arg_eq(args, "off", 3)) {
            bw_filter_set_uid(BW_UID_SILENT);
            bw_fuse_reset();
            pr_info("[KPMMON] DISARM -> silent");
        } else if (arg_eq(args, "stage=", 6)) {
            int m = 0;
            const char *q = args + 6;
            while (*q >= '0' && *q <= '9') { m = m * 10 + (*q - '0'); q++; }
            bw_set_stage(m);
            pr_info("[KPMMON] stage mask=0x%x", bw_stage_mask());
        } else if (arg_eq(args, "full=", 5)) {
            const char *v = args + 5;
            int on = (v[0] == '1');
            __atomic_store_n(&full_on, on, __ATOMIC_RELEASE);
            pr_info("[KPMMON] full=%d (full content stream type 55, path='%s' pid=%u cap=%u)",
                    on, full_path_sub, __atomic_load_n(&full_pid, __ATOMIC_RELAXED),
                    __atomic_load_n(&full_cap_bytes, __ATOMIC_RELAXED));
        } else if (arg_eq(args, "extra=", 6)) {
            set_extra_hooks(args[6] == '1', out, outlen);
        } else if (arg_eq(args, "compat=", 7)) {
            const char *v = args + 7;
            int on = (v[0] == '1');
            __atomic_store_n(&compat_on, on, __ATOMIC_RELEASE);
            pr_info("[KPMMON] compat=%d (32-bit compat hooks, installed=%d)", on, compat_hooked);
        } else if (arg_eq(args, "fullpath=", 9)) {
            const char *v = args + 9;
            int k = 0;
            __atomic_store_n(&full_sub_on, 0, __ATOMIC_RELEASE);
            while (k < 47 && v[k]) { full_path_sub[k] = v[k]; k++; }
            full_path_sub[k] = 0;
            __atomic_store_n(&full_sub_on, k > 0, __ATOMIC_RELEASE);
            pr_info("[KPMMON] fullpath='%s'", full_path_sub);
        } else if (arg_eq(args, "fullpid=", 8)) {
            u32_t v = 0;
            const char *q = args + 8;
            while (*q >= '0' && *q <= '9') { v = v * 10 + (u32_t)(*q - '0'); q++; }
            __atomic_store_n(&full_pid, v, __ATOMIC_RELEASE);
            pr_info("[KPMMON] fullpid=%u", v);
        } else if (arg_eq(args, "fullcap=", 8)) {
            u32_t v = 0;
            const char *q = args + 8;
            while (*q >= '0' && *q <= '9') { v = v * 10 + (u32_t)(*q - '0'); q++; }
            if (v == 0) v = BW_FULL_CAP_BYTES;
            if (v < 1024u) v = 1024u;
            if (v > 4194304u) v = 4194304u;
            __atomic_store_n(&full_cap_bytes, v, __ATOMIC_RELEASE);
            pr_info("[KPMMON] fullcap=%u", v);
        } else if (arg_eq(args, "fdpath=", 7)) {
            const char *v = args + 7;
            int on = (v[0] == '1');
            __atomic_store_n(&fdpath_on, on, __ATOMIC_RELEASE);
            pr_info("[KPMMON] fdpath=%d (fget+d_path reverse lookup)", on);
        } else if (arg_eq(args, "stream=", 7)) {
            bw_stream_set(args[7] == '1');
        } else if (arg_eq(args, "freeze_on_kill=", 15)) {
            bw_set_freeze_on_kill(args[15] == '1');
            pr_info("[KPMMON] freeze_on_kill=%d", bw_freeze_on_kill());
        } else if (arg_eq(args, "mark=", 5)) {
            char tag[32];
            int k = 0;
            while (k < 31 && args[5 + k] && k < 31) { tag[k] = args[5 + k]; k++; }
            tag[k] = 0;
            if (k > 0) emit(BW_LIFECYCLE, tag, 0);
            pr_info("[KPMMON] mark=%s", tag);
        } else if (arg_eq(args, "selftest", 8)) {
            pr_info("[KPMMON] SELFTEST uid=%d pid=%d c2u=%d nf=%d regs=%d comm=%d cpus=%u per_cpu=%u cntfrq=%u stage=0x%x",
                    getuid_p ? 1 : 0, getpid_p ? 1 : 0, copy_to_user_p ? 1 : 0,
                    (bpf_cfu_p || probe_ur_p || nofault_p) ? 1 : 0, regs_mode, comm_off,
                    bw_cpu_count(), bw_per_cpu_n(), bw_hook_cntfrq(), bw_stage_mask());
            emit(BW_LIFECYCLE, "v7.11.0-selftest", 0);
        } else {
            goto do_status;
        }
    } else {
do_status:
        u32_t tu = bw_filter_uid();
        pr_info("[KPMMON] status seq=%u head=%lu drops=%lu target=%s comm=%d cpus=%u per_cpu=%u cntfrq=%u gen=%u stage=0x%x freeze_on_kill=%d frozen=%d stop=%s stream=%d stream_bytes=%lu",
                bw_ring_seq(), bw_ring_head_total(), bw_ring_drops_total(),
                tu == BW_UID_SILENT ? "silent" : (tu ? "uid" : "all-apps"),
                comm_off, bw_cpu_count(), bw_per_cpu_n(), bw_hook_cntfrq(),
                bw_reset_gen(), bw_stage_mask(), bw_freeze_on_kill(),
                bw_frozen(), bw_stop_reason(), bw_stream_on(), bw_stream_bytes());
        char drop_cpu_buf[96];
        {
            int k = 0;
            unsigned int nc = bw_cpu_count();
            if (nc > 8) nc = 8;
            for (unsigned int c = 0; c < nc && k < 90; c++) {
                unsigned long v = (unsigned long)bw_ring_cpu_drops(c);
                if (c) drop_cpu_buf[k++] = '/';
                if (v == 0) { drop_cpu_buf[k++] = '0'; continue; }
                char t[20]; int tl = 0;
                while (v && tl < 19) { t[tl++] = (char)('0' + v % 10); v /= 10; }
                while (tl && k < 90) drop_cpu_buf[k++] = t[--tl];
            }
            drop_cpu_buf[k] = 0;
        }
        pr_info("[KPMMON] fuse tripped=%d commit=%u/%u raw=%u/%u fusedrop=%lu prio_drop=%lu drop_cls=%lu/%lu/%lu/%lu/%lu/%lu/%lu diag openat=%lu copyfail=%lu magic=%lu fdreg=%lu evict=%lu readhit=%lu pread=%lu/%lu cap_caller=%u cap_pathret=%u cap_stack=%u prctl_skip=%lu fdpath=%lu/%lu readfull=%lu/%lu fullcfg=%d/%u/%u/%s ffds=%u compat=%d/%d fmeta=%lu extra=%d/%d drop_cpu=%s",
                bw_fuse_tripped(), bw_fuse_commit(), BW_ARM_MAX_COMMIT,
                bw_fuse_events(), BW_ARM_MAX_RAW, bw_fuse_drop(), bw_prio_drop(),
                bw_drop_class(0), bw_drop_class(1), bw_drop_class(2), bw_drop_class(3),
                bw_drop_class(4), bw_drop_class(5), bw_drop_class(6),
                dbg_openat, dbg_copyfail, dbg_magic, dbg_fdreg, dbg_fd_evict,
                dbg_readhit, dbg_pread_param, dbg_pread_sample,
                bw_cap_caller(), bw_cap_pathret(), bw_cap_stack(),
                __atomic_load_n(&dbg_prctl_noise, __ATOMIC_RELAXED),
                __atomic_load_n(&dbg_fdpath_hit, __ATOMIC_RELAXED),
                __atomic_load_n(&dbg_fdpath_miss, __ATOMIC_RELAXED),
                __atomic_load_n(&dbg_readfull, __ATOMIC_RELAXED),
                __atomic_load_n(&dbg_readfull_cap, __ATOMIC_RELAXED),
                __atomic_load_n(&full_on, __ATOMIC_RELAXED),
                __atomic_load_n(&full_pid, __ATOMIC_RELAXED),
                __atomic_load_n(&full_cap_bytes, __ATOMIC_RELAXED),
                full_path_sub,
                full_active_fds(), __atomic_load_n(&compat_on, __ATOMIC_RELAXED), compat_hooked,
                hstream_meta_emitted, extra_hooks_on, extra_hooks_active(), drop_cpu_buf);
        {
            ulong_t sr_total = 0, sr_top = 0;
            u32_t top_pid = 0, top_fd = 0;
            int active = 0;
            for (int i = 0; i < FD_TABLE_N; i++) {
                u32_t c = __atomic_load_n(&sr_throttle[i], __ATOMIC_RELAXED);
                if (!c) continue;
                active++;
                sr_total += c;
                if (c > sr_top) {
                    sr_top = c;
                    top_pid = __atomic_load_n(&sr_pid[i], __ATOMIC_RELAXED);
                    top_fd  = (u32_t)__atomic_load_n(&sr_fd[i], __ATOMIC_RELAXED);
                }
            }
            pr_info("[KPMMON] sr active=%d total=%lu top_pid=%u top_fd=%u top_n=%lu (真实短读次数,未压缩)",
                    active, sr_total, top_pid, top_fd, sr_top);
        }
    }
    if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
}

void bbw_install(void) {
    int found = 0, miss = 0, installed = 0, c2u_raw = 0;
    getuid_p = (typeof(getuid_p))resolve_sys("sys_getuid");
    getpid_p = (typeof(getpid_p))resolve_sys("sys_getpid");
    copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("__arch_copy_to_user");
    strncpy_from_user_p = (typeof(strncpy_from_user_p))kallsyms_lookup_name("strncpy_from_user");
    /* 4.19: copy_from_kernel_nofault 读用户地址会 -EFAULT(rc=-14)，
     * 必须改用内核导出的用户态读取 bpf_copy_from_user / probe_user_read。 */
    bpf_cfu_p = (typeof(bpf_cfu_p))kallsyms_lookup_name("bpf_copy_from_user");
    fget_p = (typeof(fget_p))kallsyms_lookup_name("fget");
    fput_p = (typeof(fput_p))kallsyms_lookup_name("fput");
    d_path_p = (typeof(d_path_p))kallsyms_lookup_name("d_path");
    probe_ur_p = (typeof(probe_ur_p))kallsyms_lookup_name("probe_user_read");
    nofault_p = (typeof(nofault_p))kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!nofault_p)
        nofault_p = (typeof(nofault_p))kallsyms_lookup_name("probe_kernel_read");
    user_read_p = user_read_impl;
    if (!copy_to_user_p) {
        copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("raw_copy_to_user");
        c2u_raw = 1;
    }
    derive_comm_off();
    regs_mode = kallsyms_lookup_name("sys_openat") ? 0 : 1;
    bw_filter_reset();
    bw_ring_init();   /* dynamic CPU rings before any hook goes live */

    pr_info("[KPMMON] v7.11.0 init uid=%d pid=%d c2u=%d(%s) sfu=%d nf=%d regs=%d comm=%d arm64sys=%d cpus=%u per_cpu=%u cntfrq=%u",
            getuid_p ? 1 : 0, getpid_p ? 1 : 0, copy_to_user_p ? 1 : 0,
            c2u_raw ? "raw" : "arch", strncpy_from_user_p ? 1 : 0,
            (bpf_cfu_p || probe_ur_p || nofault_p) ? 1 : 0, regs_mode, comm_off, compat_arm64,
            bw_cpu_count(), bw_per_cpu_n(), bw_hook_cntfrq());

    for (unsigned int i = 0; i < ENT_N; i++) {
        ents[i].addr = resolve_sys(ents[i].sym);
        if (!ents[i].addr) {
            if (ents[i].optional) {
                pr_info("[KPMMON] skip optional %s (absent in this kernel)", ents[i].sym);
                continue;
            }
            pr_info("[KPMMON] resolve fail %s", ents[i].sym); miss++; continue;
        }
        found++;
        /* v6.0.9: 逐 syscall inline hook_wrap（v6.0.2/6.0.4 实测可加载；
         * d05 的 hook_syscalln(fp_hook_wrap) 在活机上挂 4 个即 panic，
         * el0_svc_common 单 hook 同样 panic）。4.4 的 fp_nr 项仍走 hook_syscalln。 */
        hook_err_t err;
        if (!regs_mode && ents[i].fp_nr) {
            err = hook_syscalln(ents[i].fp_nr, ents[i].nargs, ents[i].before, ents[i].after, 0);
        } else {
            int argno = regs_mode ? 1 : ents[i].nargs;
            err = hook_wrap(ents[i].addr, argno, ents[i].before, ents[i].after, 0);
        }
        if (!err) {
            ents[i].active = 1; installed++;
            if (ents[i].sym[0] == '_') compat_hooked++;
            pr_info("[KPMMON] hooked %s nr=%d", ents[i].sym, ents[i].nr);
        }
        else pr_info("[KPMMON] hook fail %s nr=%d err=%d", ents[i].sym, ents[i].nr, err);
    }
    pr_info("[KPMMON] resolve summary found=%d miss=%d installed=%d arm64sys=%d compat_hooks=%d",
            found, miss, installed, compat_arm64, compat_hooked);
    emit(BW_LIFECYCLE, "v7.11.0-init ts=cntvct cntfrq", 0);
}

void bbw_uninstall(void) {
    /* 先抓统计再 shutdown（shutdown 会释放 ring 并把 g_hdr 置 0），
     * 否则下面打印 head/drops 必 NULL 解引用 Oops。 */
    bw_u32_t seq = bw_ring_seq();
    bw_ulong_t head = bw_ring_head_total();
    bw_ulong_t drops = bw_ring_drops_total();
    bw_set_freeze_on_kill(0);
    bw_ring_shutdown();
    for (unsigned int i = 0; i < ENT_N; i++) {
        if (ents[i].active) {
            if (!regs_mode && ents[i].fp_nr)
                unhook_syscalln(ents[i].fp_nr, ents[i].before, ents[i].after);
            else
                unhook(ents[i].addr);
            ents[i].active = 0;
        }
    }
    pr_info("[KPMMON] v7.11.0 exit seq=%u head=%lu drops=%lu", seq, head, drops);
}