/* kpm-monitor v6.0.0 — per-CPU lock-free event ring (128B wire format unchanged)
 *
 * References: Linux ftrace lockless ring buffer design (producer/consumer mode),
 * BPF_MAP_TYPE_RINGBUF reserve/submit, KernelTrace kernel/src/ring.c + kapi.c,
 * stackplz kernel-side filtering, SignalTracer signal axes.
 *
 * R1 concurrency rule: writers NEVER advance tail (drop-new-when-full). With
 * CONFIG_PREEMPT=y + local_daif_restore(DAIF_PROCCTX) on Mystic 4.19, syscall
 * hook writers can be preempted on the same CPU; advancing tail from a writer
 * could reclaim an in-flight slot and corrupt records. Only drain advances tail
 * via CAS on committed slots. Tail evidence is protected by high-water priority
 * admission + freeze_on_kill instead of overwriting oldest.
 */
#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <ksyms.h>
#include <linux/printk.h>
#include <linux/string.h>

#include <bw_ring.h>
#include <bw_filter.h>

#define BW_MAX_DRAIN_EVT 4096u      /* bounded batch (Perfetto cpu_reader.cc max_pages) */
#define BW_HIGH_WATER_DIV 10u       /* v6.0.16: > 9/10 full -> priority admission */

struct bw_dedup {
    bw_u16_t type;
    bw_u32_t hash;
    bw_u32_t slot;
    bw_u32_t seq;
};

struct bw_slot {
    struct bw_evt ev;
    volatile bw_u32_t committed;    /* == ev.seq once fully published */
};

struct bw_ring_hdr {
    volatile bw_ulong_t head __attribute__((aligned(64)));  /* next index to reserve */
    volatile bw_ulong_t tail __attribute__((aligned(64)));  /* next index to drain */
    volatile bw_ulong_t drops;
    struct bw_dedup dedup[BW_DEDUP_SLOTS];
    bw_u32_t dedup_next;
};

static struct bw_ring_hdr *g_hdr;
static struct bw_slot *g_slots;
static bw_u32_t g_nr_cpus = 0, g_per_cpu = 0;
static void *(*g_vzalloc_p)(unsigned long) = 0;
static void (*g_vfree_p)(const void *) = 0;
static int g_dynamic = 0;

/* 4.4 / no-vzalloc static fallback: 8 CPUs * 256 events ~= 272KB BSS */
static struct bw_ring_hdr g_hdr_fb[8];
static struct bw_slot g_slots_fb[8 * BW_MIN_PER_CPU];

static volatile bw_u32_t evt_seq = 0;
static volatile bw_u32_t fuse_commit = 0;
static volatile bw_u32_t fuse_events = 0;
static volatile int fuse_tripped = 0;
#define BW_CALLER_CAP    512u
#define BW_STACK_CAP     256u
#define BW_PATHRET_CAP   2048u
#define BW_NEWHOOK_CAP   256u
static volatile bw_u32_t cap_caller = 0, cap_stack = 0, cap_pathret = 0, cap_newhook = 0;
static volatile bw_ulong_t fuse_drop = 0;
static volatile bw_u32_t sig_cap_kill = 0, sig_cap_exit = 0, clone_cap_thread = 0;
static volatile bw_ulong_t prio_drop = 0;
static volatile bw_ulong_t drop_class[BW_DROP_CLASSES];
static volatile int stage_mask = BW_STAGE_ALL;
static volatile int freeze_on_kill = 0;
static volatile int frozen = 0;
static const char *stop_reason = "none";
static volatile int ring_off = 0, reset_busy = 0;
static volatile bw_u32_t active_put = 0, active_drain = 0;
static volatile bw_u32_t reset_gen = 1;

/* mpidr_el1 affinity -> dense cpu index (KernelTrace kapi.c method).
 * Key = affinity + 1 (0 is the empty sentinel). Never reset at runtime. */
static volatile bw_u32_t cpu_mpidr_map[BW_MAX_CPUS];
static volatile bw_u8_t cpu_fast[256] = {[0 ... 255] = 0xff};

static bw_u32_t cur_cpu(void) {
    bw_ulong_t mpidr;
    asm volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    bw_u32_t key = (bw_u32_t)(mpidr & 0x00ffffffUL) + 1u;
    bw_u8_t fast = __atomic_load_n(&cpu_fast[key & 255u], __ATOMIC_RELAXED);
    if (fast != 0xff && fast < g_nr_cpus) return fast;
    for (bw_u32_t i = 0; i < g_nr_cpus; i++) {
        bw_u32_t expected = 0;
        if (__atomic_compare_exchange_n(&cpu_mpidr_map[i], &expected, key,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&cpu_fast[key & 255u], (bw_u8_t)i, __ATOMIC_RELAXED);
            return i;
        }
        if (__atomic_load_n(&cpu_mpidr_map[i], __ATOMIC_ACQUIRE) == key) {
            __atomic_store_n(&cpu_fast[key & 255u], (bw_u8_t)i, __ATOMIC_RELAXED);
            return i;
        }
    }
    return (key - 1u) % (g_nr_cpus ? g_nr_cpus : 1u);
}

static void *resolve_vzalloc(void) {
    void *p = (void *)kallsyms_lookup_name("vzalloc");
    if (!p) p = (void *)kallsyms_lookup_name("vzalloc_noprof");
    return p;
}

void bw_ring_init(void) {
    bw_ulong_t *nr_cpu_ids_p = (bw_ulong_t *)kallsyms_lookup_name("nr_cpu_ids");
    bw_u32_t nr = nr_cpu_ids_p ? (bw_u32_t)*nr_cpu_ids_p : 8u;
    if (!nr || nr > BW_MAX_CPUS) nr = BW_MAX_CPUS;
    g_vzalloc_p = (void *(*)(unsigned long))resolve_vzalloc();
    g_vfree_p = (void (*)(const void *))kallsyms_lookup_name("vfree");

    /* v6.0.16: 2048 slots/CPU (8 CPUs -> 16384 events ~= 2.2MB vzalloc).
     * 8192/CPU (8.9MB) 曾崩溃（真因后续证明是 usercopy 参数序，但仍保守保持
     * <=2048/CPU；drop-new 兜底不变，不因容量上升破坏不卡死约束）。 */
    bw_u32_t p2 = BW_PER_CPU_DEFAULT;
    g_per_cpu = p2;

    g_dynamic = 0;
    if (g_vzalloc_p && g_vfree_p) {
        struct bw_ring_hdr *h = (struct bw_ring_hdr *)g_vzalloc_p(
            (bw_ulong_t)nr * sizeof(struct bw_ring_hdr));
        if (h) {
            while (p2 >= BW_MIN_PER_CPU) {
                struct bw_slot *s = (struct bw_slot *)g_vzalloc_p(
                    (bw_ulong_t)nr * p2 * sizeof(struct bw_slot));
                if (s) {
                    g_hdr = h; g_slots = s; g_nr_cpus = nr; g_per_cpu = p2;
                    g_dynamic = 1;
                    pr_info("[KPMMON] ring vzalloc cpus=%u per_cpu=%u dynamic=1", nr, p2);
                    break;
                }
                p2 >>= 1;
            }
            if (!g_dynamic) g_vfree_p(h);
        }
    }
    if (!g_dynamic) {
        g_nr_cpus = nr <= 8 ? nr : 8u;
        g_per_cpu = BW_MIN_PER_CPU;
        g_hdr = g_hdr_fb; g_slots = g_slots_fb;
        pr_info("[KPMMON] ring static fallback cpus=%u per_cpu=%u", g_nr_cpus, g_per_cpu);
    }
    for (bw_u32_t i = 0; i < BW_MAX_CPUS; i++) cpu_mpidr_map[i] = 0;
    for (int i = 0; i < 256; i++) cpu_fast[i] = 0xff;
    bw_ring_reset();
    __atomic_store_n(&ring_off, 0, __ATOMIC_RELEASE);
}

void bw_ring_shutdown(void) {
    __atomic_store_n(&ring_off, 1, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    bw_u32_t wait = 0;
    while ((__atomic_load_n(&active_put, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&active_drain, __ATOMIC_ACQUIRE)) && wait < 20000000u) {
        asm volatile("yield" ::: "memory");
        wait++;
    }
    if (g_dynamic && g_hdr && g_slots && g_vfree_p) {
        g_vfree_p(g_slots); g_vfree_p(g_hdr);
    }
    g_hdr = 0; g_slots = 0; g_dynamic = 0;
}

static void do_reset(void) {
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) {
        struct bw_ring_hdr *h = &g_hdr[c];
        __atomic_store_n(&h->head, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&h->tail, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&h->drops, 0, __ATOMIC_RELAXED);
        for (bw_u32_t i = 0; i < g_per_cpu; i++)
            __atomic_store_n(&g_slots[c * g_per_cpu + i].committed, 0, __ATOMIC_RELAXED);
        for (int i = 0; i < BW_DEDUP_SLOTS; i++) h->dedup[i].hash = 0;
        h->dedup_next = 0;
    }
    __atomic_store_n(&evt_seq, 0, __ATOMIC_RELAXED);
    __atomic_add_fetch(&reset_gen, 1, __ATOMIC_RELEASE);
    bw_fuse_reset();
}

void bw_ring_reset(void) {
    __atomic_store_n(&reset_busy, 1, __ATOMIC_RELEASE);
    bw_u32_t wait = 0;
    while ((__atomic_load_n(&active_put, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&active_drain, __ATOMIC_ACQUIRE)) && wait < 20000000u) {
        asm volatile("yield" ::: "memory");
        wait++;
    }
    do_reset();
    __atomic_store_n(&reset_busy, 0, __ATOMIC_RELEASE);
}

static void fuse_trip(const char *why) {
    __atomic_store_n(&fuse_tripped, 1, __ATOMIC_RELEASE);
    bw_filter_silent();
    stop_reason = why;
    pr_info("[KPMMON] FUSE TRIP %s raw=%u/%u commit=%u/%u -> silent (re-arm: uid=N)",
            why, (unsigned)__atomic_load_n(&fuse_events, __ATOMIC_RELAXED),
            BW_ARM_MAX_RAW,
            (unsigned)__atomic_load_n(&fuse_commit, __ATOMIC_RELAXED),
            BW_ARM_MAX_COMMIT);
}

int bw_fuse_ok(void) {
    if (__atomic_load_n(&ring_off, __ATOMIC_ACQUIRE)) return 0;
    if (__atomic_load_n(&reset_busy, __ATOMIC_ACQUIRE)) return 0;
    if (__atomic_load_n(&frozen, __ATOMIC_ACQUIRE)) return 0;
    if (bw_filter_silent()) return 0;
    if (__atomic_load_n(&fuse_tripped, __ATOMIC_ACQUIRE)) return 0;
    if (__atomic_load_n(&fuse_commit, __ATOMIC_RELAXED) >= BW_ARM_MAX_COMMIT) {
        fuse_trip("commit"); return 0;
    }
    if (__atomic_load_n(&fuse_events, __ATOMIC_RELAXED) >= BW_ARM_MAX_RAW) {
        fuse_trip("raw"); return 0;
    }
    return 1;
}

void bw_fuse_reset(void) {
    __atomic_store_n(&fuse_commit, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&fuse_events, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&fuse_tripped, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&fuse_drop, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&sig_cap_kill, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&sig_cap_exit, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&clone_cap_thread, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cap_caller, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cap_stack, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cap_pathret, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&cap_newhook, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&prio_drop, 0, __ATOMIC_RELAXED);
    for (int i = 0; i < BW_DROP_CLASSES; i++)
        __atomic_store_n(&drop_class[i], 0, __ATOMIC_RELAXED);
    __atomic_store_n(&frozen, 0, __ATOMIC_RELEASE);
    stop_reason = "none";
}

int bw_stage_mask(void) { return __atomic_load_n(&stage_mask, __ATOMIC_ACQUIRE); }
void bw_set_stage(int mask) { __atomic_store_n(&stage_mask, mask & BW_STAGE_ALL, __ATOMIC_RELEASE); }
int bw_frozen(void) { return __atomic_load_n(&frozen, __ATOMIC_ACQUIRE); }
int bw_freeze_on_kill(void) { return __atomic_load_n(&freeze_on_kill, __ATOMIC_ACQUIRE); }
void bw_set_freeze_on_kill(int on) { __atomic_store_n(&freeze_on_kill, on ? 1 : 0, __ATOMIC_RELEASE); }
const char *bw_stop_reason(void) { return stop_reason; }

static bw_u32_t bw_hash_data(const char *d, int len, int nul_term) {
    bw_u32_t h = 2166136261u;
    for (int i = 0; i < len; i++) {
        char ch = d[i];
        if (nul_term && !ch) break;
        h ^= (bw_u8_t)ch; h *= 16777619u;
    }
    return h ? h : 1;
}
static void bw_copy_evt(struct bw_evt *dst, const struct bw_evt *src) {
    bw_ulong_t *d = (bw_ulong_t *)dst;
    const bw_ulong_t *s = (const bw_ulong_t *)src;
    for (unsigned int i = 0; i < sizeof(struct bw_evt) / sizeof(bw_ulong_t); i++)
        d[i] = s[i];
}

static int bw_event_class(bw_u16_t type) {
    if (type >= 9 && type <= 14) return 0;      /* signal */
    if (type == 12 || type == 18) return 1;     /* exit */
    if (type == 40 || type == 41) return 2;     /* caller / stack */
    if (type == 30) return 3;                   /* PATH_RET */
    if (type == 1 || type == 2 || type == 3 || type == 4 || type == 22) return 4;
    /* v6.0.16: 反调试/网络关键事件升为高水位优先类，避免仅因 ring 占用超过
     * 高水位而被主动丢弃；满槽(used>=g_per_cpu)仍按 drop-new 兜底防卡死。 */
    if (type == 5 || type == 6 || type == 8 || type == 19 || type == 20 ||
        type == 32 || type == 33 || type == 37 || type == 38 || type == 39 ||
        type == 43 || type == 44) return 4;
    if (type >= 25 && type <= 29) return 5;     /* samples */
    return 6;                                   /* low-value noise */
}
static int bw_is_priority(bw_u16_t type) { return bw_event_class(type) <= 4; }
static void bw_account_drop(bw_u16_t type, int prio) {
    if (prio) __atomic_add_fetch(&prio_drop, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&drop_class[bw_event_class(type)], 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&fuse_drop, 1, __ATOMIC_RELAXED);
    /* v6.0.11: 同步计入 per-CPU drops（此前 h->drops 从不递增，status drops
     * 与 drain drops_out 恒 0，只有 fusedrop/drop_cls 在计数）。 */
    struct bw_ring_hdr *h = g_hdr;
    if (h) {
        bw_u32_t c = cur_cpu();
        if (c < g_nr_cpus) __atomic_add_fetch(&h[c].drops, 1, __ATOMIC_RELAXED);
    }
}

/* R1: drop-new-when-full; writers NEVER advance tail. */
static bw_ulong_t bw_reserve(struct bw_ring_hdr *h) {
    bw_ulong_t w = __atomic_load_n(&h->head, __ATOMIC_RELAXED);
    bw_ulong_t t = __atomic_load_n(&h->tail, __ATOMIC_ACQUIRE);
    if (w - t >= g_per_cpu) return (bw_ulong_t)-1;
    bw_ulong_t slot = __atomic_fetch_add(&h->head, 1, __ATOMIC_ACQ_REL);
    if (slot - t >= g_per_cpu) return (bw_ulong_t)-1;  /* lost race */
    return slot;
}

/* v6.0.15: seq 与 per-CPU 槽位必须按同一顺序分配。否则同核两个可抢占写者
 * 各自「先抢槽后取 seq」会交错（槽0 拿 seq5、槽1 拿 seq4），drain 按槽顺序
 * 读出来就是 5,4 倒序。这里屏蔽本核 IRQ 把「取 seq + 预留槽」做成极小临界区，
 * 保证同核槽序 == seq 序；跨核仍由 drain 按 seq 归并。 */
static inline bw_ulong_t daif_save(void) {
    bw_ulong_t f;
    asm volatile("mrs %0, daif" : "=r"(f) :: "memory");
    asm volatile("msr daifset, #2" ::: "memory");
    return f;
}
static inline void daif_restore(bw_ulong_t f) {
    asm volatile("msr daif, %0" :: "r"(f) : "memory");
}
static bw_ulong_t bw_reserve_seq(struct bw_ring_hdr *h, bw_u32_t *seq_out) {
    bw_ulong_t f = daif_save();
    bw_u32_t seq = __atomic_add_fetch(&evt_seq, 1, __ATOMIC_RELAXED);
    bw_ulong_t w = bw_reserve(h);
    daif_restore(f);
    *seq_out = seq;
    return w;
}

static void bw_publish(bw_u32_t cpu, bw_ulong_t w, const struct bw_evt *ev) {
    struct bw_slot *s = &g_slots[cpu * g_per_cpu + (w & (g_per_cpu - 1))];
    bw_copy_evt(&s->ev, ev);
    __atomic_store_n(&s->committed, ev->seq, __ATOMIC_RELEASE);
}

static void bw_dedup_invalidate(struct bw_ring_hdr *h, bw_u32_t slot) {
    for (int i = 0; i < BW_DEDUP_SLOTS; i++)
        if (h->dedup[i].hash && h->dedup[i].slot == slot) h->dedup[i].hash = 0;
}

/* R9: freeze only on lethal signals or armed-uid exit; vendor RT signals (e.g. sig=32)
 * and unrelated system exits must not lock the ring forever. */
static int bw_should_freeze(bw_u16_t type, const char *data, int len, bw_u32_t uid) {
    if (!bw_freeze_on_kill()) return 0;
    if (type >= 9 && type <= 14) {
        int sig = 0;
        if (data && len >= 12)
            for (int z = 0; z < 4; z++) ((char *)&sig)[z] = data[8 + z];
        if (sig == 9 || sig == 6 || sig == 11 || sig == 15 || sig == 5 || sig == 8) {
            stop_reason = "kill"; return 1;
        }
        return 0;
    }
    if (type == 12 || type == 18) {
        bw_u32_t tu = bw_filter_uid();
        if (tu == 0 || tu == uid) { stop_reason = "exit"; return 1; }
    }
    return 0;
}

int bw_evt_put(bw_u16_t type, const char *data, int len, bw_u16_t stage) {
    int ok = 0;
    bw_u32_t uid = 0;
    /* v6.0.10: 先登记 in-flight 再检查 ring_off（seq_cst 与 shutdown 配对），
     * 防止 shutdown 释放 g_hdr/g_slots 后这里才解引用导致 NULL 解引用 Oops。 */
    __atomic_add_fetch(&active_put, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ring_off, __ATOMIC_SEQ_CST) || !g_hdr || !g_slots) goto out;
    if (!bw_fuse_ok()) goto out;
    if (!(bw_stage_mask() & stage)) goto out;
    uid = (bw_u32_t)bw_hook_getuid();
    if (!bw_hook_uid_wanted(uid, type)) goto out;
    if (!bw_filter_ok(uid, type, data, len)) goto out;

    bw_u32_t cpu = cur_cpu();
    struct bw_ring_hdr *h = &g_hdr[cpu];
    bw_ulong_t used = __atomic_load_n(&h->head, __ATOMIC_RELAXED) -
                      __atomic_load_n(&h->tail, __ATOMIC_ACQUIRE);
    if (used >= g_per_cpu || (used > (g_per_cpu * 9u) / BW_HIGH_WATER_DIV &&
                              !bw_is_priority(type))) {
        bw_account_drop(type, used < g_per_cpu);
        goto out;
    }
    /* R8: caller/stack/pathret caps enforced AFTER uid + dynamic filter so
     * non-target process activity never starves target-side call-chain evidence. */
    if (type == 40) {
        if (__atomic_add_fetch(&cap_caller, 1, __ATOMIC_RELAXED) > BW_CALLER_CAP) goto out;
    } else if (type == 41) {
        if (__atomic_add_fetch(&cap_stack, 1, __ATOMIC_RELAXED) > BW_STACK_CAP) goto out;
    } else if (type == 30) {
        if (__atomic_add_fetch(&cap_pathret, 1, __ATOMIC_RELAXED) > BW_PATHRET_CAP) goto out;
    } else if (type == 37 || type == 38 || type == 39) {
        /* v6.0.12: prctl/personality/kcmp 共用 cap 从回调入口移到 uid+filter 之后：
         * 之前挂在 on_prctl 入口，全系统 bionic PR_SET_VMA 洪水秒烧完 256 配额，
         * 目标进程的 PRCTL/PERSONALITY/KCMP 事件全部被静默吞掉。 */
        if (__atomic_add_fetch(&cap_newhook, 1, __ATOMIC_RELAXED) > BW_NEWHOOK_CAP) goto out;
    }
    /* caps AFTER all filters so rejected signals never consume "who killed" budget */
    if (type >= 9 && type <= 14) {
        if (__atomic_add_fetch(&sig_cap_kill, 1, __ATOMIC_RELAXED) > BW_SIG_CAP_KILL) goto out;
    } else if (type == 12 || type == 18) {
        if (__atomic_add_fetch(&sig_cap_exit, 1, __ATOMIC_RELAXED) > BW_SIG_CAP_EXIT) goto out;
    } else if (type == 31) {
        if (__atomic_add_fetch(&clone_cap_thread, 1, __ATOMIC_RELAXED) > BW_CLONE_CAP_THR) goto out;
    }
    __atomic_add_fetch(&fuse_events, 1, __ATOMIC_RELAXED);

    bw_u32_t pid = (bw_u32_t)bw_hook_getpid();
    bw_u32_t hval = bw_hash_data(data, len == 0 ? BW_PAYLOAD : len, len == 0);

    for (int i = 0; i < BW_DEDUP_SLOTS; i++) {
        struct bw_dedup *dd = &h->dedup[i];
        if (!dd->hash || dd->type != type || dd->hash != hval) continue;
        bw_u32_t slot = dd->slot & (g_per_cpu - 1);
        struct bw_slot *s = &g_slots[cpu * g_per_cpu + slot];
        if (s->ev.seq != dd->seq || s->ev.type != type) { dd->hash = 0; continue; }
        bw_u16_t n = ++s->ev.n;
        if ((n & 127) == 0) {
            bw_u32_t nseq = 0;
            bw_ulong_t w = bw_reserve_seq(h, &nseq);
            if (w != (bw_ulong_t)-1) {
                struct bw_evt ev;
                bw_copy_evt(&ev, &s->ev);
                bw_dedup_invalidate(h, (bw_u32_t)(w & (g_per_cpu - 1)));
                ev.seq = nseq;
                ev.n = bw_hook_disp_n(type, data, len, n, pid);
                bw_publish(cpu, w, &ev);
                __atomic_add_fetch(&fuse_commit, 1, __ATOMIC_RELAXED);
                ok = 1;
            }
        } else ok = 1;
        goto done;
    }

    {
        bw_u32_t nseq = 0;
        bw_ulong_t w = bw_reserve_seq(h, &nseq);
        if (w == (bw_ulong_t)-1) { bw_account_drop(type, 0); goto out; }
        bw_dedup_invalidate(h, (bw_u32_t)(w & (g_per_cpu - 1)));
        struct bw_evt ev;
        ev.ts = bw_hook_now();
        ev.uid = uid;
        ev.pid = pid;
        ev.seq = nseq;
        ev.type = type;
        ev.n = 1;
        for (int i = 0; i < BW_PAYLOAD; i++) ev.data[i] = 0;
        if (data) {
            int lim;
            if (len == 0) {
                lim = 0;
                while (lim < BW_PAYLOAD - 1 && data[lim]) lim++;
            } else lim = len > BW_PAYLOAD - 1 ? BW_PAYLOAD - 1 : len;
            for (int i = 0; i < lim; i++) ev.data[i] = data[i];
        }
        bw_hook_fill_comm(&ev);
        bw_publish(cpu, w, &ev);
        __atomic_add_fetch(&fuse_commit, 1, __ATOMIC_RELAXED);
        bw_u32_t di = h->dedup_next++ & (BW_DEDUP_SLOTS - 1);
        h->dedup[di].type = type;
        h->dedup[di].hash = hval;
        h->dedup[di].slot = (bw_u32_t)(w & (g_per_cpu - 1));
        h->dedup[di].seq = ev.seq;
        ok = 1;
    }
done:
    if (ok && bw_should_freeze(type, data, len, uid))
        __atomic_store_n(&frozen, 1, __ATOMIC_RELEASE);
out:
    __atomic_sub_fetch(&active_put, 1, __ATOMIC_RELEASE);
    return ok;
}

/* Seq-ordered merge drain. peek=1 uses local cursors and never advances tail. */
bw_ulong_t bw_ring_drain(char *ubuf, bw_ulong_t count, int peek, bw_ulong_t *drops_out) {
    __atomic_add_fetch(&active_drain, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ring_off, __ATOMIC_SEQ_CST) || !g_hdr || !g_slots) {
        __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
        return 0;
    }
    bw_ulong_t max = count / BW_EVT_SZ;
    if (max > BW_MAX_DRAIN_EVT) max = BW_MAX_DRAIN_EVT;
    bw_ulong_t cur[BW_MAX_CPUS];
    for (bw_u32_t c = 0; c < g_nr_cpus; c++)
        cur[c] = __atomic_load_n(&g_hdr[c].tail, __ATOMIC_ACQUIRE);
    bw_ulong_t written = 0;
    while (written < max) {
        int best = -1;
        bw_u32_t best_seq = 0;
        struct bw_evt best_ev;
        int blocked = 0;
        for (bw_u32_t c = 0; c < g_nr_cpus; c++) {
            bw_ulong_t w = __atomic_load_n(&g_hdr[c].head, __ATOMIC_ACQUIRE);
            bw_ulong_t t = __atomic_load_n(&g_hdr[c].tail, __ATOMIC_ACQUIRE);
            if (cur[c] < t) cur[c] = t;
            if (cur[c] >= w || cur[c] - t >= g_per_cpu) continue;
            struct bw_slot *s = &g_slots[c * g_per_cpu + (cur[c] & (g_per_cpu - 1))];
            bw_u32_t committed = __atomic_load_n(&s->committed, __ATOMIC_ACQUIRE);
            if (!committed || committed != s->ev.seq) {
                /* v6.0.14: 写者可能正在填充该槽。此前直接 continue 会越过这个
                 * 更旧 seq 的未提交槽、先吐出别的 CPU 的新 seq，多核并发下
                 * 产生 seq 乱序（实测 4 进程洪泛出现 180/179 这类倒序）。
                 * 有界让出等提交；仍不提交则本轮停止，保持 drain 输出严格有序。 */
                int tries = 0;
                while (tries < 2000) {
                    asm volatile("yield" ::: "memory");
                    committed = __atomic_load_n(&s->committed, __ATOMIC_ACQUIRE);
                    if (committed && committed == s->ev.seq) break;
                    tries++;
                }
                if (!committed || committed != s->ev.seq) { blocked = 1; continue; }
            }
            if (best < 0 || (bw_u32_t)(s->ev.seq - best_seq) < 0x80000000u) {
                best = (int)c; best_seq = s->ev.seq;
                bw_copy_evt(&best_ev, &s->ev);
            }
        }
        if (blocked || best < 0) break;
        if (bw_hook_copy_to_user(ubuf + written * BW_EVT_SZ, &best_ev, BW_EVT_SZ) != 0)
            break;
        cur[best]++;
        if (!peek) {
            struct bw_ring_hdr *h = &g_hdr[best];
            bw_ulong_t expected = cur[best] - 1;
            if (!__atomic_compare_exchange_n(&h->tail, &expected, cur[best],
                                             0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                break;
        }
        written++;
    }
    if (drops_out) {
        bw_ulong_t d = 0;
        for (bw_u32_t c = 0; c < g_nr_cpus; c++)
            d += __atomic_load_n(&g_hdr[c].drops, __ATOMIC_RELAXED);
        *drops_out = d;
    }
    __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
    return written * BW_EVT_SZ;
}

bw_u32_t bw_ring_seq(void) { return __atomic_load_n(&evt_seq, __ATOMIC_RELAXED); }
bw_ulong_t bw_ring_head_total(void) {
    bw_ulong_t n = 0;
    struct bw_ring_hdr *h = g_hdr;
    if (!h) return 0;
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) n += __atomic_load_n(&h[c].head, __ATOMIC_RELAXED);
    return n;
}
bw_ulong_t bw_ring_drops_total(void) {
    bw_ulong_t d = 0;
    struct bw_ring_hdr *h = g_hdr;
    if (!h) return 0;
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) d += __atomic_load_n(&h[c].drops, __ATOMIC_RELAXED);
    return d;
}
bw_u32_t bw_fuse_commit(void) { return __atomic_load_n(&fuse_commit, __ATOMIC_RELAXED); }
bw_u32_t bw_fuse_events(void) { return __atomic_load_n(&fuse_events, __ATOMIC_RELAXED); }
int bw_fuse_tripped(void)     { return __atomic_load_n(&fuse_tripped, __ATOMIC_ACQUIRE); }
bw_ulong_t bw_fuse_drop(void) { return __atomic_load_n(&fuse_drop, __ATOMIC_RELAXED); }
bw_ulong_t bw_prio_drop(void) { return __atomic_load_n(&prio_drop, __ATOMIC_RELAXED); }
bw_u32_t bw_cap_caller(void)  { return __atomic_load_n(&cap_caller, __ATOMIC_RELAXED); }
bw_u32_t bw_cap_stack(void)   { return __atomic_load_n(&cap_stack, __ATOMIC_RELAXED); }
bw_u32_t bw_cap_pathret(void) { return __atomic_load_n(&cap_pathret, __ATOMIC_RELAXED); }
bw_ulong_t bw_drop_class(int idx) {
    return idx >= 0 && idx < BW_DROP_CLASSES ? __atomic_load_n(&drop_class[idx], __ATOMIC_RELAXED) : 0;
}
bw_u32_t bw_cpu_count(void) { return g_nr_cpus; }
bw_u32_t bw_per_cpu_n(void) { return g_per_cpu; }
bw_u32_t bw_reset_gen(void) { return __atomic_load_n(&reset_gen, __ATOMIC_ACQUIRE); }