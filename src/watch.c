/* bbw v4.4.4 — 二进制环形缓冲事件流 + comm 标签 + 魔法路径读取通道
 *
 * 相对 v4.3 的修复（依据真机 4.4.302 / 4.19.325 实测）：
 *   0. v4.4.4：getuid/getpid 用 sys_ 全名解析；路径拷贝改用内核 strncpy_from_user
 *   1. 符号兼容：4.4 导出 sys_*、4.19+ 导出 __arm64_sys_*，resolve_sys() 自动回退
 *   2. dedup：全临界区加锁 + seq 校验，修环形覆盖后吞事件 / 撕裂槽越界写
 *   3. 路径过滤恢复子串语义（v4.3 的前缀匹配漏掉 /vendor/.../libfrida*.so）
 *   4. hash 字符串按 NUL 终止：修栈垃圾致去重失效 + "v4-init" 越界读
 *   5. ch_fds 空槽哨兵 -1；nargs 按真实签名；不调用 kf_ 系列及 memcpy 辅助函数
 *
 * 事件结构（64B 定长，小端；PC 侧解码）：
 *   u64 ts(jiffies) | u32 uid | u32 pid | u32 seq | u16 type | u16 n
 *   char comm[16] | char data[24]
 *
 * 内核纪律：printk 定参；钩子内不睡眠不分配；有界循环；probe 不重试。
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
    BW_EXIT_GROUP, BW_SIGQUEUE, BW_TGSIGQUEUE,
    BW_LIFECYCLE, BW_READCH
};

/* ---------- 事件与环形缓冲 ---------- */
#define EVT_SZ   64
#define EVT_N    1024
#define PAYLOAD  24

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
static volatile ulong_t ring_head = 0;   /* 写指针（累计事件数） */
static volatile ulong_t ring_tail = 0;   /* 最老事件 */
static ulong_t ring_drops = 0;
static u32_t evt_seq = 0;

/* 多生产者自旋锁（textshadow 同款模式） */
static volatile int bw_lock = 0;
static inline void bw_lock_a(void) {
    while (__atomic_test_and_set(&bw_lock, __ATOMIC_ACQUIRE))
        while (bw_lock) { asm volatile("yield" ::: "memory"); }
}
static inline void bw_lock_r(void) { __atomic_clear(&bw_lock, __ATOMIC_RELEASE); }

/* 不依赖内核/kfunc 的定长字符串工具（KPM 里不引 memcpy/strlen 符号） */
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

/* ---------- 内核符号 ---------- */
static long (*getuid_p)(void) = 0;
static long (*getpid_p)(void) = 0;
static ulong_t (*copy_to_user_p)(void *, const void *, ulong_t) = 0;
static long (*strncpy_from_user_p)(char *, const void *, long) = 0;
/* 4.19 上连内核 strncpy_from_user 也读不到用户指针；nofault 读取兜底 */
static long (*nofault_read_p)(void *, const void *, unsigned long) = 0;
static ulong_t *jiffies_p = 0;
static int comm_off = -1;
static int compat_arm64 = 0;   /* 本次走 __arm64_sys_* 回退的符号数 */
static int regs_mode = 0;      /* 4.19: __arm64_sys_* 是 pt_regs 包装，参数在 regs->regs[N] */

/* 4.19 实测：__arm64_sys_openat 只有 1 个参数 (const struct pt_regs *)，
 * 真实 syscall 参数在 regs->regs[0..5]；4.4 的 sys_openat 直接就是 4 参函数。
 * a->arg1 在 4.19 上读到的是垃圾（实测 0x38）。arm64 pt_regs.regs[0] 偏移 0。 */
static inline ulong_t sysarg(void *f, int n) {
    if (regs_mode) {
        ulong_t regs = ((hook_fargs8_t *)f)->arg0;
        return *(ulong_t *)((char *)regs + n * 8);
    }
    return ((hook_fargs8_t *)f)->args[n];
}

/* 4.4: sys_*；4.19+: __arm64_sys_*。实测两台机完全互斥。
 * 注意：ents[] 里写的是 "sys_openat" 全名，拼回退串前必须剥掉 "sys_"，
 * 否则会得到不存在的 "__arm64_sys_sys_openat"（v4.4.1 实测 15 个全 miss）。 */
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

/* 运行时派生 task_struct.comm 偏移：扫 init_task 找 "swapper"（兼容 "swapper/N"）
 * 4.4 / 4.19 的 task_struct 布局不同，动态扫描比写死偏移可靠；
 * 校验第 8 字节必须是 NUL 或 '/'，避免扫到相邻内存里的同名词误判。 */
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

/* ---------- 去重（×N 原位更新 + 心跳） ---------- */
#define DEDUP_SLOTS 32
/* seq 用于识别物理槽已被环形覆盖：陈旧 dedup 项必须作废 */
static struct { u16_t type; u32_t hash; u32_t slot; u32_t seq; } dedup[DEDUP_SLOTS];
static int dedup_next = 0;

static void dedup_invalidate_slot(u32_t slot) {
    for (int i = 0; i < DEDUP_SLOTS; i++)
        if (dedup[i].hash && dedup[i].slot == slot) dedup[i].hash = 0;
}

/* nul_term=1: 路径串，遇 NUL 停（不读栈上残留字节）；=0: 定长二进制 */
static u32_t hash24(const char *d, int len, int nul_term) {
    u32_t h = 2166136261u;
    for (int i = 0; i < len; i++) {
        char ch = d[i];
        if (nul_term && !ch) break;
        h ^= (u8_t)ch; h *= 16777619u;
    }
    return h ? h : 1;
}

/* 统一入环出口（len：data 有效字节数；路径类传 0 表示 NUL 串）
 * uid 门槛：只记目标 app（uid>10000）——系统/shell 后台噪音不进环。
 * 信号/进程/读取类事件全 uid 记录：致命 SIGABRT 的发送者是 root 上下文。 */
static void evt_put(u16_t type, const char *data, int len) {
    long cur_uid = getuid_p ? getuid_p() : 0;
    switch (type) {
    case BW_OPENAT: case BW_READLINKAT: case BW_FACCESSAT:
    case BW_FSTATAT: case BW_SOCKET:
        if (cur_uid <= 10000) return;
        default:
        break;
    }
    u32_t h = (len == 0) ? hash24(data, PAYLOAD, 1) : hash24(data, len, 0);

    bw_lock_a();

    /* 整个查找+更新在锁内：防止多 CPU 重复 ++n / 撕裂 dedup 表 */
    for (int i = 0; i < DEDUP_SLOTS; i++) {
        if (!dedup[i].hash || dedup[i].type != type || dedup[i].hash != h) continue;
        u32_t slot = dedup[i].slot;
        if (ring[slot].seq != dedup[i].seq || ring[slot].type != type) {
            dedup[i].hash = 0;   /* 槽已被别的事件覆盖：陈旧项作废 */
            continue;
        }
        u16_t n = ++ring[slot].n;
        if ((n & 127) == 0) {
            u32_t hslot = ring_head % EVT_N;
            dedup_invalidate_slot(hslot);
            struct bw_evt *e = &ring[hslot];
            bbw_copy_evt(e, &ring[slot]);
            e->seq = ++evt_seq;
            e->n = n;
            ring_head++;
            if (ring_head - ring_tail > EVT_N) {
                ring_tail = ring_head - EVT_N;
                ring_drops++;
            }
        }
        bw_lock_r();
        return;
    }

    u32_t slot = ring_head % EVT_N;
    dedup_invalidate_slot(slot);
    struct bw_evt *e = &ring[slot];
    e->ts = jiffies_p ? *jiffies_p : 0;
    e->uid = (u32_t)cur_uid;
    e->pid = getpid_p ? (u32_t)getpid_p() : 0;
    e->seq = ++evt_seq;
    e->type = type;
    e->n = 1;
    for (int i = 0; i < PAYLOAD; i++) e->data[i] = 0;
    if (data) {
        int lim;
        if (len == 0) {
            lim = bbw_strlen(data);
            if (lim > PAYLOAD - 1) lim = PAYLOAD - 1;
        } else {
            lim = len > PAYLOAD - 1 ? PAYLOAD - 1 : len;
        }
        for (int i = 0; i < lim; i++) e->data[i] = data[i];
    }
    fill_comm(e);

    dedup[dedup_next].type = type;
    dedup[dedup_next].hash = h;
    dedup[dedup_next].slot = slot;
    dedup[dedup_next].seq = e->seq;
    dedup_next = (dedup_next + 1) % DEDUP_SLOTS;

    ring_head++;
    if (ring_head - ring_tail > EVT_N) {
        ring_tail = ring_head - EVT_N;
        ring_drops++;
    }
    bw_lock_r();
}

/* ---------- 路径过滤（子串匹配，v2.1 语义） ---------- */
static const char *path_filter[] = {
    "/proc", "/sys", "/data/adb", "/su", "/sbin", "/system/bin/su",
    "magisk", "zygisk", "frida", "libhhh", "/data/local/tmp",
    /* v4.3 漏掉的关键词，恢复 */
    "gum", "apatch", "xposed", "lsposed", "riru", "edxposed",
    "memfd", "tracerpid", "/sdcard/Download", "/dev/ptmx"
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

/* ---------- 读取通道（魔法路径 /data/local/tmp/.bbwdump） ---------- */
#define BW_DUMP_PATH "/data/local/tmp/.bbwdump"
struct ch_fd { int fd; ulong_t cursor; };
static struct ch_fd ch_fds[8];   /* fd == -1 表示空槽 */

/* 临时诊断计数器（ctl0 status 打印，定位读取通道断点） */
static ulong_t dbg_openat = 0, dbg_copyfail = 0, dbg_pathhit = 0;
static ulong_t dbg_magic = 0, dbg_fdreg = 0, dbg_readhit = 0;

static int uid_can_drain(void) {
    long u = getuid_p ? getuid_p() : 9999;
    return u == 0 || u == 2000 || u == 1000;
}

/* 4.19 实测 KP 的 compat_strncpy_from_user 几乎每次返回 <=0（34222 次
 * openat / 34235 次失败），改用内核导出的 strncpy_from_user（两台机都有）；
 * 拿不到再回退 KP helper。 */
static long bbw_copy_path(char *dst, const void *src, long n) {
    long r = -1;
    if (strncpy_from_user_p) {
        r = strncpy_from_user_p(dst, src, n);
        if (r > 0) return r;
    }
    /* nofault 逐字节读，绕开 uaccess 状态；路径一般 < 96 字节 */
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
    if (r <= 0) {
        static int ndbg = 0;
        if (++ndbg <= 3)
            pr_info("[BBW] copyfail src=%lx r=%ld sfu=%d nf=%d",
                    (ulong_t)src, r, strncpy_from_user_p ? 1 : 0, nofault_read_p ? 1 : 0);
    }
    return compat_strncpy_from_user(dst, (const char __user *)src, n);
}

/* ---------- syscall 钩子 ---------- */
static void on_openat(hook_fargs4_t *a, void *ud) {
    (void)ud;
    dbg_openat++;
    a->local.data1 = 0;   /* 框架不清 local 槽，每次入口必须显式清零 */
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) {
        dbg_copyfail++;
        return;
    }
    b[95] = 0;
    if (path_interesting(b)) { dbg_pathhit++; evt_put(BW_OPENAT, b, 0); }
    /* 读取通道命中：仅 shell/root/system，且必须整串相等 */
    {
        const char *a2 = BW_DUMP_PATH, *b2 = b;
        while (*a2 && *b2 && *a2 == *b2) { a2++; b2++; }
        if (*a2 == 0 && *b2 == 0 && uid_can_drain()) {
            dbg_magic++;
            a->local.data1 = 1;
            static int ndbg1 = 0;
            if (++ndbg1 <= 5) pr_info("[BBW] DBG1 openat matched .bbwdump uid=%ld", getuid_p ? getuid_p() : -1);
        }
    }
}
static void on_openat_after(hook_fargs4_t *a, void *ud) {
    (void)ud;
    if (a->local.data1 != 1) return;
    long fd = (long)a->ret;
    if (fd < 0) return;
    static int ndbg2 = 0;
    if (++ndbg2 <= 5) pr_info("[BBW] DBG2 after: fd=%ld data1=%lu", fd, a->local.data1);
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd == fd) { ch_fds[i].cursor = ring_tail; dbg_fdreg++; return; }
    }
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd == -1) { ch_fds[i].fd = fd; ch_fds[i].cursor = ring_tail; dbg_fdreg++; return; }
    }
}

static void on_read(hook_fargs3_t *a, void *ud) {
    (void)ud;
    int fd = (int)sysarg(a, 0);
    int slot = -1;
    for (int i = 0; i < 8; i++) {
        if (ch_fds[i].fd >= 0 && ch_fds[i].fd == fd) { slot = i; break; }
    }
    if (slot < 0) return;
    dbg_readhit++;
    static int ndbg3 = 0;
    if (++ndbg3 <= 5) pr_info("[BBW] DBG3 read matched slot=%d fd=%d", slot, fd);

    ulong_t count = sysarg(a, 2);
    char *ubuf = (char *)sysarg(a, 1);
    if (!ubuf || !count || !copy_to_user_p) { a->skip_origin = 1; a->ret = 0; return; }

    ulong_t cursor = ch_fds[slot].cursor;
    ulong_t copied = 0;
    while (copied + EVT_SZ <= count && cursor < ring_head) {
        const char *src = (const char *)ring + (cursor % EVT_N) * EVT_SZ;
        if (copy_to_user_p(ubuf + copied, src, EVT_SZ) != 0) break;
        copied += EVT_SZ;
        cursor++;
    }
    ch_fds[slot].cursor = cursor;
    if (copied == 0) ch_fds[slot].fd = -1;   /* EOF：清槽防 fd 回收碰撞 */
    a->skip_origin = 1;
    a->ret = copied;

    char info[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) info[i] = 0;
    *(int *)&info[0] = (int)fd;
    *(int *)&info[4] = (int)(copied / EVT_SZ);
    evt_put(BW_READCH, info, 8);
}

static void on_readlinkat(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0;
    if (path_interesting(b)) evt_put(BW_READLINKAT, b, 0);
}

static void on_faccessat(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0;
    if (path_interesting(b)) evt_put(BW_FACCESSAT, b, 0);
}

static void on_fstatat(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 1), 95) <= 0) return;
    b[95] = 0;
    if (path_interesting(b)) evt_put(BW_FSTATAT, b, 0);
}

static void on_execve(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char b[96];
    if (bbw_copy_path(b, (const void *)sysarg(a, 0), 95) <= 0) return;
    b[95] = 0;
    evt_put(BW_EXECVE, b, 0);
}

static void on_socket(hook_fargs3_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 1);
    *(int *)&d[8] = (int)sysarg(a, 2);
    evt_put(BW_SOCKET, d, 12);
}

#define CLONE_THREAD 0x10000
static void on_clone(hook_fargs5_t *a, void *ud) {
    (void)ud;
    if (sysarg(a, 0) & CLONE_THREAD) return;   /* 线程级降噪 */
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(ulong_t *)&d[0] = sysarg(a, 0);
    evt_put(BW_CLONE_PROC, d, 8);
}

static void on_ptrace(hook_fargs4_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    *(int *)&d[4] = (int)sysarg(a, 1);
    evt_put(BW_PTRACE, d, 8);
}

/* 信号族：pid / tid / sig 三元组 */
static void sig_evt(u16_t type, long pid, long tid, ulong_t sig) {
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)pid;
    *(int *)&d[4] = (int)tid;
    *(int *)&d[8] = (int)sig;
    evt_put(type, d, 12);
}
static void on_kill(hook_fargs2_t *a, void *ud) {
    (void)ud; sig_evt(BW_KILL, (long)sysarg(a, 0), 0, sysarg(a, 1));
}
static void on_tgkill(hook_fargs3_t *a, void *ud) {
    (void)ud; sig_evt(BW_TGKILL, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2));
}
static void on_tkill(hook_fargs2_t *a, void *ud) {
    (void)ud; sig_evt(BW_TKILL, (long)sysarg(a, 0), 0, sysarg(a, 1));
}
static void on_exit_group(hook_fargs1_t *a, void *ud) {
    (void)ud;
    char d[PAYLOAD];
    for (int i = 0; i < PAYLOAD; i++) d[i] = 0;
    *(int *)&d[0] = (int)sysarg(a, 0);
    evt_put(BW_EXIT_GROUP, d, 4);
}
static void on_sigqueueinfo(hook_fargs3_t *a, void *ud) {
    (void)ud; sig_evt(BW_SIGQUEUE, (long)sysarg(a, 0), 0, sysarg(a, 1));
}
static void on_tgsigqueueinfo(hook_fargs4_t *a, void *ud) {
    (void)ud; sig_evt(BW_TGSIGQUEUE, (long)sysarg(a, 0), (long)sysarg(a, 1), sysarg(a, 2));
}

/* ---------- 安装/卸载 ---------- */
struct hook_ent {
    const char *sym;
    int nargs;
    void *before;
    void *after;
    void *addr;
    int active;
};
static struct hook_ent ents[] = {
    {"sys_openat", 4, on_openat, on_openat_after, 0, 0},
    {"sys_read", 3, on_read, 0, 0, 0},
    {"sys_readlinkat", 4, on_readlinkat, 0, 0},
    {"sys_faccessat", 3, on_faccessat, 0, 0},
    {"sys_newfstatat", 4, on_fstatat, 0, 0},
    {"sys_execve", 3, on_execve, 0, 0},
    {"sys_socket", 3, on_socket, 0, 0},
    {"sys_clone", 5, on_clone, 0, 0},
    {"sys_ptrace", 4, on_ptrace, 0, 0},
    {"sys_kill", 2, on_kill, 0, 0},
    {"sys_tgkill", 3, on_tgkill, 0, 0},
    {"sys_tkill", 2, on_tkill, 0, 0},
    {"sys_exit_group", 1, on_exit_group, 0, 0},
    {"sys_rt_sigqueueinfo", 3, on_sigqueueinfo, 0, 0},
    {"sys_rt_tgsigqueueinfo", 4, on_tgsigqueueinfo, 0, 0},
};
#define ENT_N (sizeof(ents)/sizeof(ents[0]))

void bbw_ctl(const char *args, char *out, int outlen) {
    (void)args; (void)outlen;
    pr_info("[BBW] status seq=%u head=%lu drops=%lu comm_off=%d",
            evt_seq, ring_head, ring_drops, comm_off);
    pr_info("[BBW] diag openat=%lu copyfail=%lu pathhit=%lu magic=%lu fdreg=%lu readhit=%lu",
            dbg_openat, dbg_copyfail, dbg_pathhit, dbg_magic, dbg_fdreg, dbg_readhit);
    if (out && outlen > 4) { out[0]='o'; out[1]='k'; out[2]=0; }
}

void bbw_install(void) {
    int found = 0, miss = 0, installed = 0, c2u_raw = 0;
    /* 必须传全名 sys_getuid/sys_getpid：resolve_sys 会剥 sys_ 再拼
     * __arm64_sys_，两个内核都能命中；只传 "getuid" 在 4.4 上全 miss */
    getuid_p = (typeof(getuid_p))resolve_sys("sys_getuid");
    getpid_p = (typeof(getpid_p))resolve_sys("sys_getpid");
    copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("__arch_copy_to_user");
    strncpy_from_user_p = (typeof(strncpy_from_user_p))kallsyms_lookup_name("strncpy_from_user");
    nofault_read_p = (typeof(nofault_read_p))kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!nofault_read_p)
        nofault_read_p = (typeof(nofault_read_p))kallsyms_lookup_name("probe_kernel_read");
    if (!copy_to_user_p) {
        /* 个别内核未导出 __arch_*，退到 raw_copy_to_user（签名相同） */
        copy_to_user_p = (typeof(copy_to_user_p))kallsyms_lookup_name("raw_copy_to_user");
        c2u_raw = 1;
    }
    jiffies_p = (ulong_t *)kallsyms_lookup_name("jiffies");
    derive_comm_off();
    for (int i = 0; i < 8; i++) { ch_fds[i].fd = -1; ch_fds[i].cursor = 0; }

    /* 直接查符号判定 ABI：4.4 有 sys_openat → 直接参数；4.19 只有
     * __arm64_sys_openat（pt_regs 包装）→ sysarg() 从 regs[N] 取参 */
    regs_mode = kallsyms_lookup_name("sys_openat") ? 0 : 1;

    pr_info("[BBW] v4.4.6 init uid=%d pid=%d c2u=%d(%s) sfu=%d nf=%d regs=%d jif=%d comm=%d arm64sys=%d",
            getuid_p ? 1 : 0, getpid_p ? 1 : 0, copy_to_user_p ? 1 : 0,
            c2u_raw ? "raw" : "arch", strncpy_from_user_p ? 1 : 0,
            nofault_read_p ? 1 : 0, regs_mode, jiffies_p ? 1 : 0,
            comm_off, compat_arm64);

    for (unsigned int i = 0; i < ENT_N; i++) {
        ents[i].addr = resolve_sys(ents[i].sym);
        if (!ents[i].addr) {
            pr_info("[BBW] resolve fail %s", ents[i].sym);
            miss++;
            continue;
        }
        found++;
        hook_err_t err = hook_wrap(ents[i].addr, ents[i].nargs,
                                   ents[i].before, ents[i].after, 0);
        if (!err) {
            ents[i].active = 1;
            installed++;
            pr_info("[BBW] hooked %s", ents[i].sym);
        } else {
            pr_info("[BBW] hook fail %s err=%d", ents[i].sym, err);
        }
    }
    pr_info("[BBW] resolve summary found=%d miss=%d installed=%d arm64sys=%d",
            found, miss, installed, compat_arm64);
    evt_put(BW_LIFECYCLE, "v4.4.6-init", 0);
}

void bbw_uninstall(void) {
    for (unsigned int i = 0; i < ENT_N; i++) {
        if (ents[i].active) {
            unhook(ents[i].addr);
            ents[i].active = 0;
        }
    }
    pr_info("[BBW] v4 exit seq=%u head=%lu drops=%lu", evt_seq, ring_head, ring_drops);
}
