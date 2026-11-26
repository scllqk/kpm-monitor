/* kpm-monitor v5.6.3 — App syscall 监视器（默认完全静默） syscall 监视器：二进制环形缓冲 + fd->路径追踪 + CTL 目标门控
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
    BW_READ, BW_OPENAT2, BW_READS = 25, BW_READ_SAMPLE = 26,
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
    BW_KCMP = 39           /* v5.4: kcmp — KCMP_VM/KCMP_FILE（反注入/反多开查共享资源） */
};
#define BW_READ_SAMPLE_CAP 512
#define BW_PROC_SAMPLE_CAP 512
#define BW_PREAD_SAMPLE_CAP 256   /* v5.1: pread 采样独立 cap，256 块=16KB，不挤爆 ring */
#define BW_PREAD_PARAM_CAP 512    /* v5.1: pread 参数事件 cap，防定点重复读耗光全局预算 */
#define BW_NEWHOOK_CAP     256u   /* v5.4: prctl/personality/kcmp 三类新事件共用 cap（防洪水） */
#define BW_SIG_FIRST 9
#define BW_SIG_LAST  14

/* ---------- 事件与环形缓冲 ---------- */
#define EVT_SZ   128
#define EVT_N    4096
#define PAYLOAD  88

/* ===== v5.6.3: needle 过滤式稀疏采样（第一步：逻辑+计数，无 dump 通道） =====
 * 只把命中注入特征 needle 的 ±窗口写独立 sbuf，绕开 evt_put/bw_lock/fuse/dedup。
 * 独立 s_lock 只护索引；nofault 全在锁外做；环形覆盖最旧 + pin 区首命中锁定。
 * BSS 已由 v5.6.0-probe 实测 ~1MB 可加载，这里把占位换成真实结构。 */
#define SBUF_N      2048                 /* 环形采样条目数 */
#define SPIN_N      64                   /* pin 区：每种 needle 首命中锁一条 */
#define SREC_SZ     128                  /* 每条 = 头 40B + 数据 88B */
#define SBUF_BYTES  (SBUF_N * SREC_SZ)
#define SPIN_BYTES  (SPIN_N * SREC_SZ)
#define S_SCAN_EVERY 256                 /* 每(pid,fd)每 256 次读才扫一次（防热路径洪水） */
#define S_CHUNK    1024                  /* 分块 nofault 扫描尺寸 */
#define S_DATA_MAX 88                    /* 单条数据上限（needle 窗口 ±44B） */

struct srec {
    ulong_t ts; u32_t pid; int fd; u32_t seq;
    u32_t hit_off; u16_t hit_len; u16_t needle_id;
    char data[S_DATA_MAX];
};
static struct srec sbuf[SBUF_N];
static struct srec spin[SPIN_N];
static volatile ulong_t s_head = 0, s_scans = 0, s_hits = 0, s_drops = 0, s_pins = 0;
static volatile int s_lock = 0, s_scanning = 0;
/* 每种 needle 的 pin 是否已占（按 needle_id 索引） */
static volatile int spin_used[16];
/* 每(pid,fd)扫描节流计数：复用一个小 hash 表 */
#define S_THROTTLE_N 256
static volatile u32_t s_throttle[S_THROTTLE_N];

/* needle 表（实测恒丰 FACCESS/检测链的特征；id 用于 pin 去重 + status 可读） */
struct needle_def { const char *s; int len; };
static const struct needle_def needles[] = {
    {"frida-agent", 11}, {"re.frida", 8}, {"frida", 5}, {"gum-js", 6},
    {"magisk", 6}, {"xposed", 6}, {"substrate", 9}, {"inject_ini", 10},
    {"TracerPid", 9}, {"/data/local/tmp", 15}, {".kill", 5}, {".ss", 3},
};
#define NEEDLE_N ((int)(sizeof(needles)/sizeof(needles[0])))

static inline void s_lock_a(void) { while (__atomic_test_and_set(&s_lock, __ATOMIC_ACQUIRE)) {} }
static inline void s_lock_r(void) { __atomic_clear(&s_lock, __ATOMIC_RELEASE); }
static unsigned int s_hash(u32_t pid, int fd) {
    return (pid * 2654435761u + (u32_t)fd) & (S_THROTTLE_N - 1);
}
/* 锁内：只做 memcpy 入环 + 推进索引，绝不 nofault（风险审查硬约束） */
static void s_emit(const struct srec *r, int pin) {
    s_lock_a();
    if (pin && r->needle_id < 16 && !spin_used[r->needle_id]) {
        spin[s_pins % SPIN_N] = *r;   /* 每种 needle 首命中锁一条，永不覆盖 */
        spin_used[r->needle_id] = 1; s_pins++;
    } else {
        sbuf[s_head % SBUF_N] = *r;   /* 环形覆盖最旧 */
        s_head++;
    }
    s_lock_r();
}

/* needle 扫描：锁外分块 nofault 读用户 buffer，命中则构造 srec 入 sbuf。
 * 硬约束（风险审查）：①全部 nofault 在 s_lock 之外；②不在用户 buffer 写任何字节；
 * ③单次扫描上限 8 命中、块数上限，防 1.4MB maps 拖垮热路径；④原子防重入。 */

struct bw_evt {
    ulong_t ts;
    u32_t uid;
    u32_t pid;
    u32_t seq;
    u16_t type;
    u16_t n;
    char comm[16];
    char data[PAYLOAD];
};

static struct bw_evt ring[EVT_N];
static volatile ulong_t ring_head = 0;
static volatile ulong_t ring_tail = 0;
static ulong_t ring_drops = 0;
static u32_t evt_seq = 0;

/* 目标 uid（CTL0 uid=NNNN 下发；0 = 沿用原 uid>10000 门槛） */
/* v4.9.5 默认完全静默：未设 uid 时一个事件都不记，设 uid 后才捕获该 app。
 * 用 uid=0 显式恢复旧「所有 app」模式；用 uid=NNNN 只监控目标 app。 */
static u32_t target_uid = 0xFFFFFFFFu;   /* UID_SILENT 哨兵 */
#define UID_SILENT 0xFFFFFFFFu

/* ---------- v5.2.0 双账本熔断（无时钟依赖，跨内核稳） ----------
 * 窗口长度与防卡死用两个独立账本，任一超限即熔断：
 *   账本A commit（落盘数）：只在实际写 ring 时 ++。预算 100 万 →
 *     实测落盘 ~2000/s → 约 8 分钟窗口，正常重复读取(dedup 命中)不烧预算。
 *   账本B raw（原始准入）：bw_lock 内、dedup 循环前 ++，dedup 命中也算一次。
 *     硬顶 400 万 → 防「纯 dedup 洪水」（commit 不涨但一直拿锁+hash，
 *     规则23 反例）：10万/s 洪水约 40s、30万/s 约 13s 熔断刹车。
 * 触发动作：target_uid=UID_SILENT、ring 不清空、零锁零 hash 跳过；uid= 可复活。 */
#define ARM_MAX_COMMIT 1000000u            /* 账本A 落盘预算：100 万条（u 匹配 %u） */
#define ARM_MAX_RAW    4000000u            /* 账本B 原始准入硬顶：400 万（u） */
static volatile u32_t fuse_commit = 0;     /* 落盘计数（写 ring 时 ++） */
static volatile u32_t fuse_events = 0;     /* 原始准入计数（dedup 命中也算） */
static volatile int fuse_tripped = 0;      /* 熔断标志 */
static volatile ulong_t fuse_drop = 0;     /* 熔断后累积丢弃数（诊断） */

/* 信号/退出类入口限流计数（这类事件绕过 uid 门控，是全 uid 洪水大头）。
 * 限流只丢「超额的重复脉冲」，前若干条完整保留——"谁杀了目标"证据不丢。 */
static volatile u32_t sig_cap_kill = 0, sig_cap_exit = 0, clone_cap_thread = 0;
#define SIG_CAP_KILL   256u    /* KILL/TGKILL/TKILL/SIGQUEUE/TGSIGQUEUE 合计上限 */
#define SIG_CAP_EXIT   256u    /* EXIT_GROUP/EXIT 合计上限 */
#define CLONE_CAP_THR  512u    /* CLONE_THREAD 上限 */

static inline void fuse_trip(const char *why) {
    fuse_tripped = 1;
    target_uid = UID_SILENT;              /* 自动回静默 */
    pr_info("[KPMMON] FUSE TRIP %s raw=%u/%u commit=%u/%u -> silent (re-arm: uid=N)",
            why, fuse_events, ARM_MAX_RAW, fuse_commit, ARM_MAX_COMMIT);
}

static inline int fuse_ok(void) {
    if (target_uid == UID_SILENT) return 0;   /* 默认静默 */
    if (fuse_tripped) return 0;               /* 已熔断：零锁跳过 */
    if (fuse_commit >= ARM_MAX_COMMIT) { fuse_trip("commit"); return 0; }
    if (fuse_events >= ARM_MAX_RAW)    { fuse_trip("raw");    return 0; }
    return 1;
}

/* 重置两个账本（clear / uid= / off / init 调用） */
static inline void fuse_reset(void) {
    fuse_commit = 0; fuse_events = 0; fuse_tripped = 0; fuse_drop = 0;
    sig_cap_kill = 0; sig_cap_exit = 0; clone_cap_thread = 0;  /* v5.2: 入口限流计数一并重置 */
}

static volatile int bw_lock = 0;
static inline void bw_lock_a(void) {
    while (__atomic_test_and_set(&bw_lock, __ATOMIC_ACQUIRE))
        while (bw_lock) { asm volatile("yield" ::: "memory"); }
}
static inline void bw_lock_r(void) { __atomic_clear(&bw_lock, __ATOMIC_RELEASE); }

static int bbw_strlen(const char *s) {
    int n = 0;
    while (s[n] && n < 4096) n++;
    return n;
}
static void bbw_copy_evt(struct bw_evt *dst, const struct bw_evt *src) {
    ulong_t *d = (ulong_t *)dst;
    const ulong_t *s = (const ulong_t *)src;
    for (unsigned int i = 0; i < sizeof(struct bw_evt) / sizeof(ulong_t); i++)
        d[i] = s[i];
}

/* ---------- 内核符号与 ABI ---------- */
static long (*getuid_p)(void) = 0;
static long (*getpid_p)(void) = 0;
static ulong_t (*copy_to_user_p)(void *, const void *, ulong_t) = 0;
static long (*strncpy_from_user_p)(char *, const void *, long) = 0;
static long (*nofault_read_p)(void *, const void *, unsigned long) = 0;
/* v5.6.3: 用户 buffer 安全读取——strncpy_from_user_nofault 在 PAN 下可用，
 * 返回拷贝字节数(>0 成功 / <0 失败)。probe_kernel_read 读用户地址会 EFAULT。 */
static long (*user_read_p)(char *, const void *, long) = 0;
static ulong_t *jiffies_p = 0;

static void s_scan_buffer(u32_t pid, int fd, const char *ubuf, long n) {
    if (!ubuf || n <= 0 || !user_read_p) return;
    if (fuse_tripped || target_uid == UID_SILENT) return;          /* auto-silent 门控 */
    u32_t uid = getuid_p ? (u32_t)getuid_p() : 0;
    if (target_uid && uid != target_uid) return;                   /* uid 门控 */
    if (__atomic_test_and_set(&s_scanning, __ATOMIC_ACQUIRE)) return;  /* 防重入 */
    if (n > SBUF_BYTES) n = SBUF_BYTES;   /* 上限：256KB，防超大 buffer */
    __atomic_add_fetch(&s_scans, 1, __ATOMIC_RELAXED);

    char chunk[S_CHUNK + 64];   /* 块 + 64B 重叠（needle ≤15B，跨块不漏） */
    long off = 0;
    int emitted = 0;
    while (off < n && emitted < 8) {
        long want = n - off;
        if (want > S_CHUNK) want = S_CHUNK;
        /* strncpy_from_user_nofault: >0=拷贝字节数, <0=失败 */
        long got = user_read_p(chunk, ubuf + off, want);
        if (got <= 0) break;
        if (got < want) want = got;   /* 实际拷贝长度 */
        /* 在 chunk 内找 needle（内核栈临时缓冲比对，不改用户 buffer） */
        for (int ni = 0; ni < NEEDLE_N && emitted < 8; ni++) {
            const char *nd = needles[ni].s; int nl = needles[ni].len;
            if (nl > want) continue;
            for (int p = 0; p <= want - nl; p++) {
                int hit = 1;
                for (int k = 0; k < nl; k++) { if (chunk[p+k] != nd[k]) { hit = 0; break; } }
                if (!hit) continue;
                /* 命中：构造 srec，数据取命中点前 40B + 后 48B（≤88B） */
                struct srec r;
                for (int z = 0; z < (int)sizeof(r); z++) ((char*)&r)[z] = 0;
                r.ts = jiffies_p ? *jiffies_p : 0; r.pid = pid; r.fd = fd;
                r.hit_off = (u32_t)(off + p); r.hit_len = (u16_t)nl; r.needle_id = (u16_t)ni;
                int ds = p - 40; if (ds < 0) ds = 0;
                long take = want - ds; if (take > S_DATA_MAX) take = S_DATA_MAX;
                if (take > 0 && user_read_p(r.data, ubuf + off + ds, take) > 0) {
                    s_emit(&r, 1);            /* pin 首命中 */
                    __atomic_add_fetch(&s_hits, 1, __ATOMIC_RELAXED);
                    emitted++;
                }
                break;   /* 同一块同 needle 只记一次 */
            }
        }
        off += want - 64;   /* 64B 重叠，跨块 needle 不漏 */
        if (off < 0) off = 0;
    }
    __atomic_clear(&s_scanning, __ATOMIC_RELEASE);
}

/* v5.6.3: 对内核栈缓冲(累加满的 64B 连续数据)做 needle 匹配。
 * 与 s_scan_buffer 区别：数据在内核栈，无需 nofault，纯比对，零 PAN 风险。
 * 这是恒丰逐字节读场景的正确接入点——rs_sample/fd_acc_sample 累加出的
 * s+24 就是用户连续读出的字节(TracerPid/frida 路径)，直接扫这里。 */
static void s_scan_kbuf(u32_t pid, int fd, const char *kb, int n, ulong_t start) {
    if (!kb || n <= 0) return;
    if (fuse_tripped || target_uid == UID_SILENT) return;
    u32_t uid = getuid_p ? (u32_t)getuid_p() : 0;
    if (target_uid && uid != target_uid) return;
    __atomic_add_fetch(&s_scans, 1, __ATOMIC_RELAXED);
    for (int ni = 0; ni < NEEDLE_N; ni++) {
        const char *nd = needles[ni].s; int nl = needles[ni].len;
        if (nl > n) continue;
        for (int p = 0; p <= n - nl; p++) {
            int hit = 1;
            for (int k = 0; k < nl; k++) { if (kb[p+k] != nd[k]) { hit = 0; break; } }
            if (!hit) continue;
            struct srec r;
            for (int z = 0; z < (int)sizeof(r); z++) ((char*)&r)[z] = 0;
            r.ts = jiffies_p ? *jiffies_p : 0; r.pid = pid; r.fd = fd;
            r.hit_off = (u32_t)start + p; r.hit_len = (u16_t)nl; r.needle_id = (u16_t)ni;
            int take = n - p; if (take > S_DATA_MAX) take = S_DATA_MAX;
            for (int k = 0; k < take; k++) r.data[k] = kb[p + k];
            s_emit(&r, 1);   /* pin 首命中 */
            __atomic_add_fetch(&s_hits, 1, __ATOMIC_RELAXED);
            break;   /* 同块同 needle 只记一次 */
        }
    }
}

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
    void *p = (void *)kallsyms_lookup_name(name);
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

static void fill_comm(struct bw_evt *e) {
    for (int i = 0; i < 16; i++) e->comm[i] = 0;
    if (comm_off < 0) { e->comm[0] = '?'; return; }
    const char *c = (const char *)current + comm_off;
    for (int i = 0; i < 15; i++) {
        char ch = c[i];
        if (!ch) break;
        e->comm[i] = ch;
    }
}

/* 4.19 上 KP 的 compat_strncpy_from_user 不可靠，优先内核 strncpy_from_user，
 * 再退 nofault 逐字节读，最后才用 KP helper */
static long bbw_copy_path(char *dst, const void *src, long n) {
    long r = -1;
    if (strncpy_from_user_p) {
        r = strncpy_from_user_p(dst, src, n);
        if (r > 0) return r;
    }
    if (nofault_read_p && src) {
        long off = 0;
        char c = 0;
        while (off < n) {
            if (nofault_read_p(&c, (const char *)src + off, 1) != 0) break;
            dst[off] = c;
            if (!c) return off;
            off++;
        }
        if (off > 0) return off;
    }
    return compat_strncpy_from_user(dst, (const char __user *)src, n);
}

/* ---------- fd -> 路径表（pid+fd 哈希） ---------- */
#define FD_TABLE_N 1024
#define FD_PATH_LEN 64
struct fd_path { u32_t pid; int fd; ulong_t reads; u32_t nsamp, acc_n;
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
        if (!__atomic_load_n(&e->wanted, __ATOMIC_ACQUIRE)) return 1;
        return __atomic_load_n(&e->done, __ATOMIC_ACQUIRE);
    }
    return 0;   /* 未登记：交给慢路径 fd_note_read（它拿锁填路径） */
}

static int proc_sample_wanted(const char *p);   /* v4.9.3 前向声明 */
static void fd_put(u32_t pid, int fd, const char *path) {
    if (!path || fd < 0) return;
    bw_lock_a();
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == 0 || (e->pid == pid && e->fd == fd)) {
            e->pid = pid; e->fd = fd;
            e->reads = 0; e->nsamp = 0; e->acc_n = 0; e->last_len = -1;
            __atomic_store_n(&e->done, 0, __ATOMIC_RELEASE);
            /* v4.9.3: 只有值得采样的路径(read热路径才处理)，其余 fd 一律跳过
             * v5.2 注: 这里保持窄表(proc_sample_wanted)，不用 path_interesting 宽表——
             * 后者含 /proc /sys /data/data 等前缀，会把大批无关 fd 翻成 wanted=1
             * 走慢路径反而制造锁洪水。cat/grep 证据靠 EXECVE/OPENAT/PATH_RET 保留。 */
            __atomic_store_n(&e->wanted, (u32_t)proc_sample_wanted(path), __ATOMIC_RELEASE);
            int k = 0;
            while (k < FD_PATH_LEN - 1 && path[k]) { e->path[k] = path[k]; k++; }
            e->path[k] = 0;
            bw_lock_r(); return;
        }
    }
    bw_lock_r();
}
static void fd_get(u32_t pid, int fd, char *out, int outlen) {
    out[0] = 0;
    if (outlen < 1) return;
    bw_lock_a();
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) {
            int k = 0;
            while (k < outlen - 1 && e->path[k]) { out[k] = e->path[k]; k++; }
            out[k] = 0;
            break;
        }
    }
    bw_lock_r();
}
/* 一次读取事件里同时取路径、递增读计数并决定是否采样（单锁，热路径省一次加锁） */
static void fd_note_read(u32_t pid, int fd, ulong_t *reads, u32_t *nsamp,
                         int len, u32_t *done, int *last_len,
                         char *out, int outlen) {
    *reads = 0; *nsamp = 0; *done = 0; *last_len = -1;
    if (out && outlen > 0) out[0] = 0;
    bw_lock_a();
    unsigned int h = fd_hash(pid, fd);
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
    bw_lock_r();
}
/* /proc/self/maps 连续采样：把每次 read 的字节累加成 64B 块再发一条事件。
 * 上限 2048 条 = 128KB 连续 maps 原文；nofault 读取，不受 NUL 影响。 *
 * 注意：上限必须覆盖整个扫描周期，否则早期样本会被后续事件从 ring 挤出。 */
static int fd_acc_sample(u32_t pid, int fd, const void *ubuf, int len,
                         char *out64, ulong_t *start, u32_t cap) {
    int ready = 0;
    if (!ubuf || len <= 0 || !user_read_p) return 0;
    bw_lock_a();
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid != pid || e->fd != fd) continue;
        int space = 64 - (int)e->acc_n;
        int take = len < space ? len : space;
        if (take > 0 && user_read_p(e->acc + e->acc_n, ubuf, take) > 0)
            e->acc_n += (u32_t)take;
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
    bw_lock_r();
    return ready;
}
static void fd_del(u32_t pid, int fd) {
    bw_lock_a();
    unsigned int h = fd_hash(pid, fd);
    for (int i = 0; i < 8; i++) {
        struct fd_path *e = &fd_table[(h + i) & (FD_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { e->pid = 0; e->fd = 0; break; }
    }
    bw_lock_r();
}
static void fd_table_clear(void) {
    bw_lock_a();
    for (int i = 0; i < FD_TABLE_N; i++) {
        fd_table[i].pid = 0; fd_table[i].fd = 0;
        fd_table[i].reads = 0; fd_table[i].nsamp = 0; fd_table[i].acc_n = 0;
    }
    bw_lock_r();
}

/* ---------- v4.8.2 独立短读采样表 ----------
 * 与 fd->路径表解耦：fd_table 在大量 openat 后（实测 fdreg=11215 > 容量 1024）
 * 8 槽线性探测全满，未登记的私有 fd（如 zgcbank fd=130）无法建条目 ->
 * 采样永远不发。本表只按 (pid,fd) 累加字节，不依赖路径登记。
 * before hook 读 buf：逐字节 read 复用同一用户缓冲时，第 N 次读到的正是
 * 第 N-1 次写入的字节，64 次累加成连续 64B（MAPS_SAMPLE 已验证此机理）。 */
#define RS_TABLE_N 512
struct rs_acc { u32_t pid; int fd; u32_t reads, nsamp, acc_n; char acc[64]; };
static struct rs_acc rs_table[RS_TABLE_N];
static unsigned int rs_hash(u32_t pid, int fd) {
    return (pid * 2654435761u + (u32_t)fd) & (RS_TABLE_N - 1);
}
static void rs_table_clear(void) {
    bw_lock_a();
    for (int i = 0; i < RS_TABLE_N; i++) {
        rs_table[i].pid = 0; rs_table[i].fd = 0;
        rs_table[i].reads = 0; rs_table[i].nsamp = 0; rs_table[i].acc_n = 0;
    }
    bw_lock_r();
}
static int rs_sample(u32_t pid, int fd, const void *ubuf, int len,
                     char *out64, ulong_t *start, u32_t cap) {
    int ready = 0;
    if (!ubuf || len <= 0 || !user_read_p) return 0;
    bw_lock_a();
    unsigned int h = rs_hash(pid, fd);
    struct rs_acc *slot = 0;
    for (int i = 0; i < 8; i++) {
        struct rs_acc *e = &rs_table[(h + i) & (RS_TABLE_N - 1)];
        if (e->pid == pid && e->fd == fd) { slot = e; break; }
        if (!slot && e->pid == 0) slot = e;   /* 记住首个空位 */
    }
    if (!slot) { bw_lock_r(); return 0; }     /* 表满，静默丢弃 */
    if (slot->pid == 0) {
        slot->pid = pid; slot->fd = fd;
        slot->reads = 0; slot->nsamp = 0; slot->acc_n = 0;
    }
    slot->reads++;
    int space = 64 - (int)slot->acc_n;
    int take = len < space ? len : space;
    /* v5.6.3: 用 strncpy_from_user_nofault 读用户 buffer（PAN 安全）；
     * 旧 probe_kernel_read 读用户地址在 4.19 arm64 开 PAN 时 EFAULT，
     * 导致 acc_n 永远攒不满、逐字节采样全废（readhit=0 根因）。 */
    if (take > 0 && user_read_p && user_read_p(slot->acc + slot->acc_n, ubuf, take) > 0)
        slot->acc_n += (u32_t)take;
    if (slot->acc_n == 64 && slot->nsamp < cap) {
        for (int k = 0; k < 64; k++) out64[k] = slot->acc[k];
        *start = slot->reads - 63;
        slot->nsamp++;
        slot->acc_n = 0;
        ready = 1;
    }
    bw_lock_r();
    return ready;
}

/* ---------- 去重 ---------- */
#define DEDUP_SLOTS 64
static struct { u16_t type; u32_t hash; u32_t slot; u32_t seq; } dedup[DEDUP_SLOTS];
static int dedup_next = 0;
static ulong_t dbg_openat = 0, dbg_copyfail = 0, dbg_magic = 0;
static ulong_t dbg_fdreg = 0, dbg_readhit = 0, dbg_readsample = 0;
static ulong_t dbg_pread_sample = 0;   /* v5.1: pread 采样计数（独立 cap，clear 复位） */
static ulong_t dbg_pread_param = 0;    /* v5.1: pread 参数事件计数（独立 cap，clear 复位） */
static ulong_t dbg_newhook_cap = 0;      /* v5.4: prctl/personality/kcmp 事件计数（独立 cap，clear 复位） */

static void dedup_invalidate_slot(u32_t slot) {
    for (int i = 0; i < DEDUP_SLOTS; i++)
        if (dedup[i].hash && dedup[i].slot == slot) dedup[i].hash = 0;
}
static u32_t hash_data(const char *d, int len, int nul_term) {
    u32_t h = 2166136261u;
    for (int i = 0; i < len; i++) {
        char ch = d[i];
        if (nul_term && !ch) break;
        h ^= (u8_t)ch; h *= 16777619u;
    }
    return h ? h : 1;
}

/* uid 门控：target_uid=0 时沿用旧规则（路径类 uid>10000，信号类全记）；
 * 设了 target 时只记目标 uid + 信号/退出类（保留"谁杀的"证据） */
static int uid_wanted(u32_t uid, u16_t type) {
    int sig_or_exit = (type >= BW_SIG_FIRST && type <= BW_SIG_LAST) ||
                      type == BW_EXIT_GROUP || type == BW_EXIT || type == BW_LIFECYCLE;
    if (target_uid == UID_SILENT) return 0;   /* 默认完全静默：一个事件都不记，直到设 uid */
    if (target_uid) return (uid == target_uid) || sig_or_exit;
    switch (type) {
    case BW_OPENAT: case BW_READLINKAT: case BW_FACCESSAT: case BW_FSTATAT:
    case BW_SOCKET: case BW_CONNECT: case BW_SENDTO: case BW_GETDENTS:
    case BW_STATX: case BW_READ: case BW_READS: case BW_CLOSE: case BW_OPENAT2:
    case BW_READ_SAMPLE: case BW_PROC_READ: case BW_DIRENT:
        return uid > 10000;
    default:
        return 1;
    }
}

static void evt_put(u16_t type, const char *data, int len) {
    if (!fuse_ok()) { fuse_drop++; return; }   /* v5.0: 熔断/静默 零锁跳过 */
    u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
    if (!uid_wanted(uid, type)) return;
    u32_t h = (len == 0) ? hash_data(data, PAYLOAD, 1) : hash_data(data, len, 0);

    bw_lock_a();
    fuse_events++;       /* v5.2 账本B: 原始准入（dedup命中也算，防纯dedup洪水） */
    for (int i = 0; i < DEDUP_SLOTS; i++) {
        if (!dedup[i].hash || dedup[i].type != type || dedup[i].hash != h) continue;
        u32_t slot = dedup[i].slot;
        if (ring[slot].seq != dedup[i].seq || ring[slot].type != type) {
            dedup[i].hash = 0; continue;
        }
        u16_t n = ++ring[slot].n;
        if ((n & 127) == 0) {
            u32_t hslot = ring_head % EVT_N;
            dedup_invalidate_slot(hslot);
            struct bw_evt *e = &ring[hslot];
            bbw_copy_evt(e, &ring[slot]);
            e->seq = ++evt_seq;
            e->n = n;
            fuse_commit++;       /* v5.2 账本A: 真正落盘才计 */
            ring_head++;
            if (ring_head - ring_tail > EVT_N) {
                ring_tail = ring_head - EVT_N; ring_drops++;
            }
        }
        bw_lock_r(); return;
    }

    u32_t slot = ring_head % EVT_N;
    dedup_invalidate_slot(slot);
    struct bw_evt *e = &ring[slot];
    e->ts = jiffies_p ? *jiffies_p : 0;
    e->uid = uid;
    e->pid = getpid_p ? (u32_t)getpid_p() : 0;
    e->seq = ++evt_seq;
    fuse_commit++;              /* v5.2 账本A: 真正落盘才计 */
    e->type = type;
    e->n = 1;
    for (int i = 0; i < PAYLOAD; i++) e->data[i] = 0;
    if (data) {
        int lim;
        if (len == 0) { lim = bbw_strlen(data); if (lim > PAYLOAD - 1) lim = PAYLOAD - 1; }
        else { lim = len > PAYLOAD - 1 ? PAYLOAD - 1 : len; }
        for (int i = 0; i < lim; i++) e->data[i] = data[i];
    }
    fill_comm(e);

    dedup[dedup_next].type = type;
    dedup[dedup_next].hash = h;
    dedup[dedup_next].slot = slot;
    dedup[dedup_next].seq = e->seq;
    dedup_next = (dedup_next + 1) % DEDUP_SLOTS;

    ring_head++;
    if (ring_head - ring_tail > EVT_N) { ring_tail = ring_head - EVT_N; ring_drops++; }
    bw_lock_r();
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
#define BW_DUMP_PATH "/data/local/tmp/.kpmmondump"
struct ch_fd { int fd; ulong_t cursor; };
static struct ch_fd ch_fds[8];
static int uid_can_drain(void) {
    long u = getuid_p ? getuid_p() : 9999;
    return u == 0 || u == 2000 || u == 1000;
}

/* ---------- syscall 钩子 ---------- */
static void on_openat(hook_fargs4_t *a, void *ud) {
    (void)ud;
    dbg_openat++;
    a->local.data1 = 0;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) { dbg_copyfail++; return; }
    b[95] = 0;
    if (path_interesting(b)) evt_put(BW_OPENAT, b, 0);
    /* 路径打包进 local.data2..data7（48B）给 after hook 登记 fd->path */
    {
        char *p = (char *)&a->local.data2;
        for (int i = 0; i < 48; i++) p[i] = 0;
        for (int i = 0; i < 47 && b[i]; i++) p[i] = b[i];
    }
    const char *a2 = BW_DUMP_PATH, *b2 = b;
    while (*a2 && *b2 && *a2 == *b2) { a2++; b2++; }
    if (*a2 == 0 && *b2 == 0 && uid_can_drain()) { dbg_magic++; a->local.data1 = 1; }
}
static void on_openat_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    long fd = (long)a->ret;
    if (fd < 0) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    char path[48];
    const char *p = (const char *)&a->local.data2;
    int k = 0;
    while (k < 47 && p[k]) { path[k] = p[k]; k++; }
    path[k] = 0;
    if (path[0]) { fd_put(pid, (int)fd, path); dbg_fdreg++; }
    if (a->local.data1 != 1) return;
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd == fd) { ch_fds[i].cursor = ring_tail; return; }
    }
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd == -1) { ch_fds[i].fd = fd; ch_fds[i].cursor = ring_tail; return; }
    }
}

static void on_read(hook_fargs3_t *a, void *ud) {
    (void)ud;
    a->local.data0 = 0;   /* PROC_READ after 采样标志，before 无条件清零 */
    a->local.data4 = 0;   /* v5.6.3: needle scan 输入，before 无条件清零（防残留误扫） */
    a->local.data5 = 0;
    int fd = (int)sysarg(a, 0);
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int slot = -1;
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd >= 0 && ch_fds[i].fd == fd) { slot = i; break; }
    }
    if (slot < 0) {
        /* v4.9.2 无锁快速返回：采样已熔断的 fd 零开销跳过 */
        if (fd_skip_read(pid, fd)) return;
        /* 普通文件读取：fd->路径 + 请求长度（去重后 ×N） */
        u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
        if (uid_wanted(uid, BW_READ) || uid_wanted(uid, BW_READS)) {
            char path[FD_PATH_LEN];
            ulong_t reads = 0;
            u32_t nsamp = 0, done = 0;
            int last_len = -1;
            int rdlen = (int)sysarg(a, 2);
            /* v5.6.3: needle 过滤采样输入——所有大块读(含 maps/proc/so)存 buf/fd 到
             * data4/data5，与 PROC_READ 的 data0-3 独立，互不干扰。after 里先 scan 再走原逻辑。 */
            a->local.data4 = (rdlen >= 64) ? (ulong_t)sysarg(a, 1) : 0;
            a->local.data5 = (rdlen >= 64) ? (ulong_t)fd : 0;
            fd_note_read(pid, fd, &reads, &nsamp, rdlen, &done, &last_len,
                         path, sizeof(path));
            /* v5.5 修复：未登记路径 fd 的重复短读单独节流。
             * fd_note_read 找不到条目 → reads=0/last_len=-1，原条件
             * last_len(-1) != rdlen 恒真，每次 read 都发事件→洪水熔断。
             * 判定：path 为空(未登记) && len<=8 → 无锁原子计数，每 256 次放行 1 次。
             * 已登记 fd（path 非空）和 type26 采样路径完全不动。 */
            int emit = (reads == 1 || last_len != rdlen || (reads & 255) == 0);
            if (emit && path[0] == 0 && rdlen >= 1 && rdlen <= 8) {
                unsigned int sh = fd_hash(pid, fd);
                u32_t sc = __atomic_add_fetch(&sr_throttle[sh], 1, __ATOMIC_RELAXED);
                if (sc == 1) {   /* 首次占用：记录归属供 status 精确计数（无锁，写一次） */
                    __atomic_store_n(&sr_pid[sh], pid, __ATOMIC_RELAXED);
                    __atomic_store_n(&sr_fd[sh], fd, __ATOMIC_RELAXED);
                }
                if (((sc - 1) & SR_THROTTLE_MASK) != 0) emit = 0;  /* 首次+每256次放行 1 条 */
            }
            if (emit) {
                char d[PAYLOAD];
                for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
                *(int *)&d[0] = fd;
                *(int *)&d[4] = rdlen;
                for (int i = 0; i < PAYLOAD - 8 && path[i]; i++) d[8 + i] = path[i];
                evt_put(BW_READ, d, PAYLOAD);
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
                    if (!done && fd_acc_sample(pid, fd, (const void *)sysarg(a, 1),
                                      (int)sysarg(a, 2), s + 16, &start, 2048)) {
                        s_scan_kbuf(pid, fd, s + 16, 64, start);   /* v5.6.3: needle scan */
                        *(int *)&s[0] = fd;
                        *(int *)&s[4] = (int)sysarg(a, 2);
                        *(ulong_t *)&s[8] = start;
                        evt_put(BW_READS, s, PAYLOAD);
                    }
                }
            }
            /* v4.8.0 通用短读采样：所有 len<=8 的 read（典型逐字节扫特征），
             * 不依赖路径（覆盖 fd 未登记路径的情况，如私有 fd / 加载前打开的 fd）。
             * 排除 maps fd（它走 type 25，避免两个采样抢同一 acc 缓冲）。
             * 总量 cap 512 条防挤爆 ring；每条 64B 连续块，格式同 MAPS_SAMPLE。 */
            if (!maps_match && dbg_readsample < BW_READ_SAMPLE_CAP) {
                int len = (int)sysarg(a, 2);
                if (len >= 1 && len <= 8) {
                    char s[PAYLOAD];
                    for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
                    ulong_t start = 0;
                    if (rs_sample(pid, fd, (const void *)sysarg(a, 1),
                                  len, s + 16, &start, BW_READ_SAMPLE_CAP)) {
                        s_scan_kbuf(pid, fd, s + 16, 64, start);   /* v5.6.3: needle scan */
                        *(int *)&s[0] = fd;
                        *(int *)&s[4] = len;
                        *(ulong_t *)&s[8] = start;
                        evt_put(BW_READ_SAMPLE, s, PAYLOAD);
                        dbg_readsample++;
                    }
                }
            }
            /* v5.0 PROC_READ: 白名单 /proc 文件（status/net/tcp/task 等）在 after 采样
             * 读到的真实内容。maps 已有滞后采样，走上面 type25，这里排除。 */
            if (!maps_match && proc_sample_wanted(path)) {
                a->local.data0 = (ulong_t)sysarg(a, 1);  /* buf 指针 */
                a->local.data1 = (ulong_t)fd;            /* fd */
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
    ulong_t cursor = ch_fds[slot].cursor;
    ulong_t copied = 0;
    while (copied + EVT_SZ <= count && cursor < ring_head) {
        const char *src = (const char *)ring + (cursor % EVT_N) * EVT_SZ;
        if (copy_to_user_p(ubuf + copied, src, EVT_SZ) != 0) break;
        copied += EVT_SZ; cursor++;
    }
    ch_fds[slot].cursor = cursor;
    if (copied == 0) ch_fds[slot].fd = -1;
    a->skip_origin = 1;
    a->ret = copied;
    char info[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) info[i] = 0;
    *(int *)&info[0] = fd;
    *(int *)&info[4] = (int)(copied / EVT_SZ);
    evt_put(BW_READCH, info, 8);
}

/* v5.0 PROC_READ after: read 返回后采样用户缓冲真实内容。
 * before 已把 buf/fd/path 存进 local；after 里 ret = 实际读取字节数。
 * 逐字节读 /proc/self/status 等时，每次 ret=1 且 buf[0] 是本次写入的真实字节，
 * 累加 64 次成连续 64B（TracerPid 行 / 端口行 / 线程名都这样逐字节读出）。 */
static void on_read_after(hook_fargs3_t *a, void *ud) {
    (void)ud;
    /* v5.6.3: needle 过滤采样——先于 PROC_READ 判断，独立走 data4/data5。
     * 节流：每 (pid,fd) 每 S_SCAN_EVERY(256) 次大块读才扫一次，防 1.4MB maps 洪水。 */
    if (a->local.data4) {
        long sn = (long)a->ret;
        u32_t spid = getpid_p ? (u32_t)getpid_p() : 0;
        int sfd = (int)a->local.data5;
        unsigned int sh = s_hash(spid, sfd);
        u32_t sc = __atomic_add_fetch(&s_throttle[sh], 1, __ATOMIC_RELAXED);
        if (sn >= 64 && (sc & (S_SCAN_EVERY - 1)) == 1)   /* 每256次扫1次(首次=1) */
            s_scan_buffer(spid, sfd, (const char *)a->local.data4, sn);
    }
    if (!a->local.data0) return;              /* before 未标记，跳过 PROC_READ */
    long n = (long)a->ret;
    if (n <= 0 || !nofault_read_p) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int fd = (int)a->local.data1;
    const char *pp = (const char *)&a->local.data2;  /* path 前 7 字符 */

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
            if (nofault_read_p(s + 24, (const char *)a->local.data0 + b * 64, 64) != 0)
                continue;
            *(int *)&s[0] = fd;
            *(int *)&s[4] = 64;
            *(ulong_t *)&s[8] = (ulong_t)(b * 64);   /* 块偏移 */
            for (int i = 0; i < 7 && pp[i]; i++) s[16 + i] = pp[i];
            evt_put(BW_PROC_READ, s, PAYLOAD);
        }
        return;
    }

    /* 小 read（逐字节/短读）：保留跨调用累加，64 次成连续 64B */
    ulong_t off = 0;  /* sample sequence no. */
    char s[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) s[i] = 0;
    if (rs_sample(pid, fd, (const void *)a->local.data0,
                  (int)n, s + 24, &off, BW_PROC_SAMPLE_CAP)) {
        s_scan_kbuf(pid, fd, s + 24, 64, off);   /* v5.6.3: needle scan */
        *(int *)&s[0] = fd;
        *(int *)&s[4] = (int)n;
        *(ulong_t *)&s[8] = off;
        for (int i = 0; i < 7 && pp[i]; i++) s[16 + i] = pp[i];
        evt_put(BW_PROC_READ, s, PAYLOAD);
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
    evt_put(BW_CLOSE, d, PAYLOAD);
    fd_del(pid, fd);
}
static void on_exit(hook_fargs1_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    if (++sig_cap_exit > SIG_CAP_EXIT) return;   /* v5.2: 退出类入口限流 */
    evt_put(BW_EXIT, d, 4);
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
    for (int i = 0; i < 12 && p[i]; i++) d[13 + i] = p[i];   /* path 前 12B */
    if ((int)a->local.data0 == BW_STATX)                    /* v5.1: statx mask 塞进空闲 d[30] */
        *(int *)&d[30] = (int)a->local.data1;
    evt_put(BW_PATH_RET, d, PAYLOAD);
}

static void on_statx(hook_fargs5_t *a, void *ud) {
    (void)ud;
    a->local.data0 = 0;   /* 无条件清零，防 after 误触发（skill 坑） */
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0;
    if (path_interesting(b)) {
        evt_put(BW_STATX, b, 0);
        path_ret_before(&a->local, BW_STATX, b);
        a->local.data1 = sysarg(a, 2);   /* statx mask → after 带出 */
    }
}
static void on_connect(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    if (nofault_read_p && sysarg(a, 1))
        nofault_read_p(d, (const void *)sysarg(a, 1), 16);
    *(int *)&d[16] = (int)sysarg(a, 0);
    evt_put(BW_CONNECT, d, 20);
}
static void on_sendto(hook_fargs6_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 2);
    *(int *)&d[8] = (int)sysarg(a, 3);
    evt_put(BW_SENDTO, d, 12);
}
static void on_getdents(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 2);
    evt_put(BW_GETDENTS, d, 8);
    a->local.data0 = (ulong_t)sysarg(a, 1);   /* dirent buf，after 用 */
    a->local.data1 = (ulong_t)sysarg(a, 0);   /* fd */
}
/* getdents64 after: 解析用户 dirent 缓冲的 d_name，采样目录项名。
 * linux_dirent64 布局: d_ino(8) d_off(8) d_reclen(2) d_type(1) d_name[]。
 * 壳枚举 /proc/self/task、/proc/self/fd 找 frida 线程名/注入器 fd 走这里。 */
static void on_getdents_after(hook_fargs3_t *a, void *ud) {
    (void)ud;
    long n = (long)a->ret;
    if (n <= 0 || !a->local.data0 || !nofault_read_p) return;
    u32_t pid = getpid_p ? (u32_t)getpid_p() : 0;
    int fd = (int)a->local.data1;
    u32_t uid = (u32_t)(getuid_p ? getuid_p() : 0);
    if (!uid_wanted(uid, BW_DIRENT)) return;
    char *buf = (char *)a->local.data0;
    long pos = 0;
    while (pos + 19 <= n) {
        unsigned short reclen = 0;
        if (nofault_read_p(&reclen, buf + pos + 16, 2) != 0) break;
        if (reclen < 19 || pos + reclen > n) break;
        char name[32];
        for (int i = 0; i < 31; i++) name[i] = 0;
        nofault_read_p(name, buf + pos + 19, 31);  /* d_name */
        if (name[0]) {
            char d[PAYLOAD];
            for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
            *(int *)&d[0] = fd;
            *(int *)&d[4] = (int)pid;
            for (int i = 0; i < 40 && name[i]; i++) d[8 + i] = name[i];
            evt_put(BW_DIRENT, d, PAYLOAD);
        }
        pos += reclen;
    }
}
static void on_readlinkat(hook_fargs4_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { evt_put(BW_READLINKAT, b, 0); path_ret_before(&a->local, BW_READLINKAT, b); }
}
static void on_faccessat(hook_fargs3_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { evt_put(BW_FACCESSAT, b, 0); path_ret_before(&a->local, BW_FACCESSAT, b); }
}
static void on_fstatat(hook_fargs4_t *a, void *ud) {
    (void)ud; a->local.data0 = 0; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0; if (path_interesting(b)) { evt_put(BW_FSTATAT, b, 0); path_ret_before(&a->local, BW_FSTATAT, b); }
}
static void on_execve(hook_fargs3_t *a, void *ud) {
    (void)ud; char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 0), 95) <= 0) return;
    b[95] = 0; evt_put(BW_EXECVE, b, 0);
}
static void on_socket(hook_fargs3_t *a, void *ud) {
    (void)ud; char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 1);
    *(int *)&d[8] = (int)sysarg(a, 2);
    evt_put(BW_SOCKET, d, 12);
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
    evt_put(BW_SIGACTION, d, 16);
}
static void on_sigaltstack(hook_fargs2_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* sigaltstack(const stack_t *ss, stack_t *old_ss) — 只记 ss 指针
     * xcrash 装备用信号栈会调这里；ss!=0 = 启用 */
    *(ulong_t *)&d[0] = sysarg(a, 0);               /* ss 指针 */
    evt_put(BW_SIGALTSTACK, d, 8);
}
static void on_schedaff(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    /* sched_getaffinity(pid, len, mask) — 只记 pid + len（CPU 位图长度）
     * 反调试/反模拟器常查 CPU 拓扑判断是否跑在特定环境 */
    *(int *)&d[0] = (int)sysarg(a, 0);              /* pid */
    *(int *)&d[4] = (int)sysarg(a, 1);              /* cpusetsize */
    evt_put(BW_SCHEDAFF, d, 8);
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
        evt_put(BW_PREAD, d, 16);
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
    if (!a->local.data0 || !nofault_read_p) return;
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
        if (nofault_read_p(s + 24, (const char *)a->local.data0 + b * 64, 64) != 0)
            continue;
        *(int *)&s[0] = fd;
        *(int *)&s[4] = 64;
        *(long *)&s[8] = base_off + b * 64;   /* 真实文件偏移 */
        evt_put(BW_PREAD_SAMPLE, s, PAYLOAD);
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
static void on_prctl(hook_fargs5_t *a, void *ud) {
    (void)ud;
    if (dbg_newhook_cap >= BW_NEWHOOK_CAP) return;   /* 入口 cap：超额零锁 return */
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);              /* option */
    *(ulong_t *)&d[8] = sysarg(a, 1);               /* arg2 */
    *(ulong_t *)&d[16] = sysarg(a, 2);              /* arg3 */
    evt_put(BW_PRCTL, d, 24);
    dbg_newhook_cap++;
}

/* personality(unsigned int personality) — 1 参
 * ADDR_NO_RANDOMIZE(0x0040000) = 反 ASLR；ADDR_COMPAT_LAYOUT = 反布局随机化。 */
static void on_personality(hook_fargs1_t *a, void *ud) {
    (void)ud;
    if (dbg_newhook_cap >= BW_NEWHOOK_CAP) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);              /* personality 值 */
    evt_put(BW_PERSONALITY, d, 8);
    dbg_newhook_cap++;
}

/* kcmp(pid_t pid1, pid_t pid2, int type, unsigned long idx1, idx2) — 5 参
 * KCMP_VM(1)/KCMP_FILE(0) 查两进程是否共享 VM/fd — 反注入/反多开/反调试标志。 */
static void on_kcmp(hook_fargs5_t *a, void *ud) {
    (void)ud;
    if (dbg_newhook_cap >= BW_NEWHOOK_CAP) return;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);              /* pid1 */
    *(int *)&d[4] = (int)sysarg(a, 1);              /* pid2 */
    *(int *)&d[8] = (int)sysarg(a, 2);              /* type */
    *(ulong_t *)&d[16] = sysarg(a, 3);              /* idx1 */
    *(ulong_t *)&d[24] = sysarg(a, 4);              /* idx2 */
    evt_put(BW_KCMP, d, 32);
    dbg_newhook_cap++;
}
#define CLONE_THREAD 0x10000
static void on_clone(hook_fargs5_t *a, void *ud) {
    (void)ud;
    ulong_t flags = sysarg(a, 0);
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    if (flags & CLONE_THREAD) {
        /* v5.0 #5: 线程创建也记（旧版直接 return 丢掉）——检测线程诞生的
         * 唯一 syscall 层信号。evt_put 内部 uid 门控保证只记目标 app。
         * v5.2: 目标 app 自己的线程风暴也需限流，前 512 条已足够看检测线程诞生。 */
        if (++clone_cap_thread > CLONE_CAP_THR) return;
        *(ulong_t *)&d[0] = flags;
        evt_put(BW_CLONE_THREAD, d, 8);
        return;
    }
    *(ulong_t *)&d[0] = flags;
    evt_put(BW_CLONE_PROC, d, 8);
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
    evt_put(BW_PTRACE, d, PAYLOAD);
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
    evt_put(BW_PTRACE_RET, d, PAYLOAD);
}
static void sig_evt(u16_t type, long pid, long tid, ulong_t sig) {
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)pid;
    *(int *)&d[4] = (int)tid;
    *(int *)&d[8] = (int)sig;
    /* v5.2: 信号类绕过 uid 门控(全 uid 记)，是洪水大头。前 256 条完整保留
     * (谁杀了目标/自杀信号的证据)，超额重复脉冲在入口就丢，不进锁+hash。 */
    if (++sig_cap_kill > SIG_CAP_KILL) return;
    evt_put(type, d, 12);
}
static void on_kill(hook_fargs2_t *a, void *ud) { (void)ud; sig_evt(BW_KILL, (long)sysarg(a, 0), 0, sysarg(a, 1)); }
static void on_tgkill(hook_fargs3_t *a, void *ud) { (void)ud; sig_evt(BW_TGKILL, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2)); }
static void on_tkill(hook_fargs2_t *a, void *ud) { (void)ud; sig_evt(BW_TKILL, (long)sysarg(a, 0), 0, sysarg(a, 1)); }
static void on_exit_group(hook_fargs1_t *a, void *ud) {
    (void)ud; char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    if (++sig_cap_exit > SIG_CAP_EXIT) return;   /* v5.2: 退出类入口限流 */
    evt_put(BW_EXIT_GROUP, d, 4);
}
static void on_sigqueueinfo(hook_fargs3_t *a, void *ud) { (void)ud; sig_evt(BW_SIGQUEUE, (long)sysarg(a, 0), 0, sysarg(a, 1)); }
static void on_tgsigqueueinfo(hook_fargs4_t *a, void *ud) { (void)ud; sig_evt(BW_TGSIGQUEUE, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2)); }

/* ---------- 安装/卸载/控制 ---------- */
struct hook_ent { const char *sym; int nargs; void *before; void *after; void *addr; int active; };
static struct hook_ent ents[] = {
    {"sys_openat", 4, on_openat, on_openat_after, 0, 0},
    {"sys_read", 3, on_read, on_read_after, 0, 0},
    {"sys_close", 1, on_close, 0, 0, 0},
    {"sys_exit", 1, on_exit, 0, 0, 0},
    {"sys_statx", 5, on_statx, path_ret_after, 0, 0},
    {"sys_connect", 3, on_connect, 0, 0, 0},
    {"sys_sendto", 6, on_sendto, 0, 0, 0},
    {"sys_getdents64", 3, on_getdents, on_getdents_after, 0, 0},
    {"sys_readlinkat", 4, on_readlinkat, path_ret_after, 0, 0},
    {"sys_faccessat", 3, on_faccessat, path_ret_after, 0, 0},
    {"sys_newfstatat", 4, on_fstatat, path_ret_after, 0, 0},
    {"sys_execve", 3, on_execve, 0, 0},
    {"sys_socket", 3, on_socket, 0, 0},
    {"sys_clone", 5, on_clone, 0, 0},
    {"sys_ptrace", 4, on_ptrace, on_ptrace_after, 0, 0},
    {"sys_kill", 2, on_kill, 0, 0},
    {"sys_tgkill", 3, on_tgkill, 0, 0},
    {"sys_tkill", 2, on_tkill, 0, 0},
    {"sys_exit_group", 1, on_exit_group, 0, 0, 0},
    {"sys_rt_sigqueueinfo", 3, on_sigqueueinfo, 0, 0},
    {"sys_rt_tgsigqueueinfo", 4, on_tgsigqueueinfo, 0, 0},
    {"sys_rt_sigaction", 4, on_sigaction, 0, 0, 0},
    {"sys_sigaltstack", 2, on_sigaltstack, 0, 0, 0},
    {"sys_sched_getaffinity", 3, on_schedaff, 0, 0, 0},
    {"sys_pread64", 4, on_pread, on_pread_after, 0, 0},
    {"sys_prctl", 5, on_prctl, 0, 0, 0},
    {"sys_personality", 1, on_personality, 0, 0, 0},
    {"sys_kcmp", 5, on_kcmp, 0, 0, 0},
};
#define ENT_N (sizeof(ents)/sizeof(ents[0]))

static void ring_clear(void) {
    bw_lock_a();
    ring_head = 0; ring_tail = 0; evt_seq = 0; ring_drops = 0;
    fuse_reset();     /* v5.2: 两个门全部状态重置（规则23: clear 不能留旧基线） */
    for (int i = 0; i < DEDUP_SLOTS; i++) dedup[i].hash = 0;
    dedup_next = 0;
    dbg_readsample = 0;   /* v5.0 #3: clear 后 type26 采样计数复位，否则永久停摆 */
    dbg_pread_sample = 0; /* v5.1: clear 后 pread 采样计数复位 */
    dbg_pread_param = 0;  /* v5.1: clear 后 pread 参数事件计数复位 */
    dbg_newhook_cap = 0;      /* v5.4: clear 后 prctl/personality/kcmp 计数复位 */
    /* v5.5: 未登记短读节流表全部清零（规则23: clear 不留旧基线，否则首轮256次被吞） */
    for (int i = 0; i < FD_TABLE_N; i++) {
        __atomic_store_n(&sr_throttle[i], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&sr_pid[i], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&sr_fd[i], 0, __ATOMIC_RELAXED);
    }
    /* v5.6.3: needle 采样状态全清（规则23: clear 不留旧基线） */
    __atomic_store_n(&s_head, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&s_scans, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&s_hits, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&s_pins, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&s_drops, 0, __ATOMIC_RELAXED);
    for (int i = 0; i < S_THROTTLE_N; i++) __atomic_store_n(&s_throttle[i], 0, __ATOMIC_RELAXED);
    for (int i = 0; i < 16; i++) __atomic_store_n(&spin_used[i], 0, __ATOMIC_RELAXED);
    for (int i = 0; i < 8; i++) { ch_fds[i].fd = -1; ch_fds[i].cursor = 0; }
    bw_lock_r();
    fd_table_clear();
    rs_table_clear();
}
static u32_t parse_u32(const char *s) {
    u32_t v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (u32_t)(*s - '0'); s++; }
    return v;
}

void bbw_ctl(const char *args, char *out, int outlen) {
    if (args && args[0] == 'c') {          /* clear */
        ring_clear();
        pr_info("[KPMMON] ring cleared");
    } else if (args && args[0] == 'u') {   /* uid=NNNN — 布防，重置熔断基线 */
        const char *p = args;
        while (*p && *p != '=') p++;
        if (*p == '=') {
            target_uid = parse_u32(p + 1);
            fuse_reset();                  /* v5.2: 双账本全部状态重置（clear 无旧基线） */
            pr_info("[KPMMON] ARM uid=%u commit_budget=%u raw_cap=%u", target_uid, ARM_MAX_COMMIT, ARM_MAX_RAW);
        }
    } else if (args && args[0] == 'o') {   /* off — 手动回静默 */
        target_uid = UID_SILENT;
        fuse_reset();
        pr_info("[KPMMON] DISARM -> silent");
    } else {
        pr_info("[KPMMON] status seq=%u head=%lu drops=%lu target=%s comm=%d",
                evt_seq, ring_head, ring_drops,
                target_uid == UID_SILENT ? "silent" : (target_uid ? "uid" : "all-apps"), comm_off);
        pr_info("[KPMMON] fuse tripped=%d commit=%u/%u raw=%u/%u fusedrop=%lu caps sig=%u exit=%u thread=%u diag openat=%lu copyfail=%lu magic=%lu fdreg=%lu readhit=%lu pread=%lu/%lu",
                fuse_tripped, fuse_commit, ARM_MAX_COMMIT, fuse_events, ARM_MAX_RAW, fuse_drop,
                sig_cap_kill, sig_cap_exit, clone_cap_thread,
                dbg_openat, dbg_copyfail, dbg_magic, dbg_fdreg, dbg_readhit,
                dbg_pread_param, dbg_pread_sample);
        /* v5.5: 未登记短读的精确计数（真实次数，未受 1/256 节流压缩）。
         * 只在 status 调用时扫描 1024 槽 O(1024)，热路径零额外开销。
         * 输出：活动槽数 / 总次数 / 最热槽(pid,fd,次数)。 */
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
        /* v5.6.3: needle 过滤采样状态（第一步无 dump，靠计数验证采样在干活） */
        pr_info("[KPMMON] sample scans=%lu hits=%lu pins=%lu head=%lu needle_types=%d (needle-filter sparse)",
                __atomic_load_n(&s_scans, __ATOMIC_RELAXED),
                __atomic_load_n(&s_hits, __ATOMIC_RELAXED),
                __atomic_load_n(&s_pins, __ATOMIC_RELAXED),
                __atomic_load_n(&s_head, __ATOMIC_RELAXED), NEEDLE_N);
    }
    if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
}

void bbw_install(void) {
    int found = 0, miss = 0, installed = 0, c2u_raw = 0;
    getuid_p = (typeof(getuid_p))resolve_sys("sys_getuid");
    getpid_p = (typeof(getpid_p))resolve_sys("sys_getpid");
    copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("__arch_copy_to_user");
    strncpy_from_user_p = (typeof(strncpy_from_user_p))kallsyms_lookup_name("strncpy_from_user");
    nofault_read_p = (typeof(nofault_read_p))kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!nofault_read_p)
        nofault_read_p = (typeof(nofault_read_p))kallsyms_lookup_name("probe_kernel_read");
    /* v5.6.3: 用户 buffer 采样专用——strncpy_from_user_nofault（PAN 安全） */
    user_read_p = (typeof(user_read_p))kallsyms_lookup_name("strncpy_from_user_nofault");
    if (!copy_to_user_p) {
        copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("raw_copy_to_user");
        c2u_raw = 1;
    }
    jiffies_p = (ulong_t *)kallsyms_lookup_name("jiffies");
    derive_comm_off();
    regs_mode = kallsyms_lookup_name("sys_openat") ? 0 : 1;
    ring_clear();

    pr_info("[KPMMON] v5.6.3 init uid=%d pid=%d c2u=%d(%s) sfu=%d nf=%d regs=%d jif=%d comm=%d arm64sys=%d",
            getuid_p ? 1 : 0, getpid_p ? 1 : 0, copy_to_user_p ? 1 : 0,
            c2u_raw ? "raw" : "arch", strncpy_from_user_p ? 1 : 0,
            nofault_read_p ? 1 : 0, regs_mode, jiffies_p ? 1 : 0,
            comm_off, compat_arm64);
    pr_info("[KPMMON] sampling: sbuf=%dKB pin=%dKB needles=%d (needle-filter sparse, no dump)",
            SBUF_BYTES / 1024, SPIN_BYTES / 1024, NEEDLE_N);

    for (unsigned int i = 0; i < ENT_N; i++) {
        ents[i].addr = resolve_sys(ents[i].sym);
        if (!ents[i].addr) { pr_info("[KPMMON] resolve fail %s", ents[i].sym); miss++; continue; }
        found++;
        hook_err_t err = hook_wrap(ents[i].addr, ents[i].nargs,
                                   ents[i].before, ents[i].after, 0);
        if (!err) { ents[i].active = 1; installed++; pr_info("[KPMMON] hooked %s", ents[i].sym); }
        else pr_info("[KPMMON] hook fail %s err=%d", ents[i].sym, err);
    }
    pr_info("[KPMMON] resolve summary found=%d miss=%d installed=%d arm64sys=%d",
            found, miss, installed, compat_arm64);
    evt_put(BW_LIFECYCLE, "v5.6.3-init", 0);
}

void bbw_uninstall(void) {
    for (unsigned int i = 0; i < ENT_N; i++) {
        if (ents[i].active) { unhook(ents[i].addr); ents[i].active = 0; }
    }
    pr_info("[KPMMON] v5.6.3 exit seq=%u head=%lu drops=%lu", evt_seq, ring_head, ring_drops);
}
