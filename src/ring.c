/* kpm-monitor v7.0.0 — elastic chunked per-CPU lock-free ring + kthread stream drain
 *
 * 128B wire format and global monotonic seq unchanged.
 * v6.0.16 used a fixed 2048 slot/CPU array with drop-new when full. v7.0 removes
 * high-water / drop-new by backing logical per-CPU slots with lazily allocated
 * 1024-slot chunks (preallocated free pool + kthread top-up in process context).
 * Hook writers never allocate and never sleep: they pop a chunk from the free
 * pool (short spinlock) and publish; a dedicated kthread drains seq-ordered
 * events to /data/local/tmp/.kpmmonstream and recycles drained chunks.
 *
 * Concurrency:
 *  - same-CPU seq + head reservation stays in an IRQ-off critical region
 *    (v6.0.15 fix: per-CPU slot order == seq order);
 *  - chunk acquisition happens in bw_publish (IRQs enabled), never inside IRQ-off;
 *  - only drain advances tail (CAS on committed slots), so no writer's live slot
 *    is reclaimed; a chunk is recycled only after tail passes its last slot.
 */
#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <ksyms.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <asm/current.h>
#include <linux/sched.h>

#include <bw_ring.h>
#include <bw_filter.h>

struct task_struct;

#define BW_MAX_DRAIN_EVT 4096u      /* bounded batch (512KB bounce buffer) */
#define BW_CHUNK_BYTES  (BW_CHUNK_SLOTS * sizeof(struct bw_slot))
#define BW_MAX_BACKLOG  (BW_CHUNKS_PER_CPU * BW_CHUNK_SLOTS)
#define BW_POOL_CAP     (BW_MAX_CPUS * BW_CHUNKS_PER_CPU)
#define BW_STREAM_PATH  "/data/local/tmp/.kpmmonstream"
#define BW_STREAM_FLAGS 0x441       /* O_WRONLY(1) | O_CREAT(0x40) | O_APPEND(0x400) */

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
    volatile bw_ulong_t head __attribute__((aligned(64)));
    volatile bw_ulong_t tail __attribute__((aligned(64)));
    volatile bw_ulong_t drops;
    struct bw_dedup dedup[BW_DEDUP_SLOTS];
    bw_u32_t dedup_next;
};

struct bw_file;
static int bw_daemon_fn(void *unused);
static struct bw_file *(*g_filp_open_p)(const char *, int, unsigned int) = 0;
static int (*g_filp_close_p)(struct bw_file *, void *) = 0;
static long (*g_kernel_write_p)(struct bw_file *, const void *, bw_ulong_t, long *) = 0;
static struct task_struct *(*g_kthread_create_p)(int (*)(void *), void *, int, const char *, ...) = 0;
static int (*g_kthread_stop_p)(struct task_struct *) = 0;
static int (*g_kthread_should_stop_p)(void) = 0;
static int (*g_wake_up_process_p)(struct task_struct *) = 0;
static unsigned int (*g_msleep_interruptible_p)(unsigned int) = 0;
static const void *(*g_override_creds_p)(const void *) = 0;
static void (*g_revert_creds_p)(const void *) = 0;
static const void *g_writer_cred = 0;

static struct bw_ring_hdr *g_hdr;
static struct bw_slot **g_chunks;        /* [nr_cpus * BW_CHUNKS_PER_CPU] */
static struct bw_slot **g_pool;          /* free pool */
static volatile bw_u32_t g_pool_top = 0;
static volatile bw_u32_t g_pool_lock = 0;
static volatile bw_u32_t g_chunks_alloc = 0;
static char *g_bounce;                   /* host drain bounce */
static char *g_daemon_bounce;            /* kthread drain bounce (separate!) */
static volatile bw_ulong_t g_pool_wait = 0, g_backlog_wait = 0;
static volatile bw_ulong_t g_daemon_writes = 0, g_daemon_events = 0;
static volatile bw_u32_t g_cred_off = 0;
static struct bw_file *g_stream_file;
static long g_stream_pos = 0;
static volatile bw_ulong_t g_stream_bytes = 0;
static struct task_struct *g_daemon;
static volatile int stream_on = 1;

static bw_u32_t g_nr_cpus = 0, g_per_cpu = BW_CHUNK_SLOTS;
static void *(*g_vzalloc_p)(unsigned long) = 0;
static void (*g_vfree_p)(const void *) = 0;
static int g_dynamic = 0;

/* 4.4 / no-vzalloc static fallback: 8 CPUs * 256 events ~= 272KB BSS */
static struct bw_ring_hdr g_hdr_fb[8];
static struct bw_slot g_slots_fb[8 * BW_MIN_PER_CPU];
static struct bw_slot *g_chunks_fb[8 * BW_CHUNKS_PER_CPU];
static struct bw_slot *g_pool_fb[8 * BW_CHUNKS_PER_CPU];
static char g_bounce_fb[256 * BW_EVT_SZ];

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

/* Kernel threads carry u:r:kernel:s0 and are denied SELinux write to
 * /data/local/tmp (kernel_write returns -EACCES). Capture the kpatch process's
 * root cred in init (process context) and temporarily override it during writes.
 * Use KP's `task_struct_offset.cred_offset` (resolved at KPM load).
 */
static const void *capture_kpatch_cred(void) {
    int off = (int)task_struct_offset.cred_offset;
    if (off <= 0 || off > 16384) return 0;
    bw_ulong_t task = (bw_ulong_t)get_current();
    if (!task) return 0;
    const void *cred = *(const void * const *)((const char *)task + off);
    if ((bw_ulong_t)cred < 0xffff000000000000UL) return 0;
    /* kpatch exits right after load; pin cred->usage so kthread never holds a
     * freed cred pointer in override_creds (would UAF in SELinux check). */
    __atomic_add_fetch((int *)cred, 1, __ATOMIC_RELAXED);
    g_cred_off = (bw_u32_t)off;
    return cred;
}

static void *chunk_zalloc(void) {
    if (!g_vzalloc_p) return 0;
    return g_vzalloc_p((bw_ulong_t)BW_CHUNK_BYTES);
}

/* short non-blocking spinlock for pool push/pop (pointer ops only) */
static void pool_lock(void) {
    while (__atomic_exchange_n(&g_pool_lock, 1, __ATOMIC_ACQUIRE))
        asm volatile("yield" ::: "memory");
}
static void pool_unlock(void) {
    __atomic_store_n(&g_pool_lock, 0, __ATOMIC_RELEASE);
}
static void pool_push(struct bw_slot *p) {
    if (!p) return;
    pool_lock();
    bw_u32_t t = g_pool_top;
    if (t < BW_POOL_CAP) { g_pool[t] = p; g_pool_top = t + 1; }
    pool_unlock();
}
static struct bw_slot *pool_pop(void) {
    struct bw_slot *p = 0;
    pool_lock();
    if (g_pool_top) { p = g_pool[g_pool_top - 1]; g_pool_top--; }
    pool_unlock();
    return p;
}
static void daemon_wake(void) {
    if (g_wake_up_process_p && g_daemon) g_wake_up_process_p(g_daemon);
}

/* Resolve (cpu, logical slot index w) -> chunk slot. Runs in hook / drain context.
 * Never allocates; spins only if the free pool is empty, waking the kthread. */
static struct bw_slot *bw_slot_ptr(bw_u32_t cpu, bw_ulong_t w) {
    bw_u32_t ci = (bw_u32_t)(w / BW_CHUNK_SLOTS) % BW_CHUNKS_PER_CPU;
    bw_u32_t idx = cpu * BW_CHUNKS_PER_CPU + ci;
    struct bw_slot *p = __atomic_load_n(&g_chunks[idx], __ATOMIC_ACQUIRE);
    while (!p) {
        p = pool_pop();
        if (p) {
            struct bw_slot *empty = 0;
            if (__atomic_compare_exchange_n(&g_chunks[idx], &empty, p,
                                            0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                return &p[w % BW_CHUNK_SLOTS];
            }
            pool_push(p);      /* another writer installed it first */
        }
        __atomic_add_fetch(&g_pool_wait, 1, __ATOMIC_RELAXED);
        daemon_wake();
        for (bw_u32_t i = 0; i < 2000; i++) asm volatile("yield" ::: "memory");
        p = __atomic_load_n(&g_chunks[idx], __ATOMIC_ACQUIRE);
    }
    return &p[w % BW_CHUNK_SLOTS];
}

/* Recycle the chunk whose last slot was just drained by tail advanced to new_tail. */
static void recycle_chunk(bw_u32_t cpu, bw_ulong_t new_tail) {
    if (!new_tail || (new_tail % BW_CHUNK_SLOTS)) return;
    bw_u32_t ci = (bw_u32_t)((new_tail - 1) / BW_CHUNK_SLOTS) % BW_CHUNKS_PER_CPU;
    bw_u32_t idx = cpu * BW_CHUNKS_PER_CPU + ci;
    struct bw_slot *p = __atomic_load_n(&g_chunks[idx], __ATOMIC_ACQUIRE);
    if (p && __atomic_compare_exchange_n(&g_chunks[idx], &p, 0,
                                         0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        for (bw_u32_t i = 0; i < BW_CHUNK_SLOTS; i++)
            __atomic_store_n(&p[i].committed, 0, __ATOMIC_RELAXED);
        pool_push(p);
    }
}

void bw_ring_init(void) {
    bw_ulong_t *nr_cpu_ids_p = (bw_ulong_t *)kallsyms_lookup_name("nr_cpu_ids");
    bw_u32_t nr = nr_cpu_ids_p ? (bw_u32_t)*nr_cpu_ids_p : 8u;
    if (!nr || nr > BW_MAX_CPUS) nr = BW_MAX_CPUS;
    g_vzalloc_p = (void *(*)(unsigned long))resolve_vzalloc();
    g_vfree_p = (void (*)(const void *))kallsyms_lookup_name("vfree");
    g_filp_open_p = (void *)kallsyms_lookup_name("filp_open");
    g_filp_close_p = (void *)kallsyms_lookup_name("filp_close");
    g_kernel_write_p = (void *)kallsyms_lookup_name("kernel_write");
    g_kthread_create_p = (void *)kallsyms_lookup_name("kthread_create_on_node");
    g_kthread_stop_p = (void *)kallsyms_lookup_name("kthread_stop");
    g_kthread_should_stop_p = (void *)kallsyms_lookup_name("kthread_should_stop");
    g_wake_up_process_p = (void *)kallsyms_lookup_name("wake_up_process");
    g_msleep_interruptible_p = (void *)kallsyms_lookup_name("msleep_interruptible");
    g_override_creds_p = (void *)kallsyms_lookup_name("override_creds");
    g_revert_creds_p = (void *)kallsyms_lookup_name("revert_creds");
    g_writer_cred = capture_kpatch_cred();

    g_nr_cpus = nr;
    g_per_cpu = BW_CHUNK_SLOTS;
    g_dynamic = 0;
    if (g_vzalloc_p && g_vfree_p) {
        struct bw_ring_hdr *h = (struct bw_ring_hdr *)g_vzalloc_p(
            (bw_ulong_t)nr * sizeof(struct bw_ring_hdr));
        struct bw_slot **ch = (struct bw_slot **)g_vzalloc_p(
            (bw_ulong_t)nr * BW_CHUNKS_PER_CPU * sizeof(struct bw_slot *));
        struct bw_slot **pool = (struct bw_slot **)g_vzalloc_p(
            (bw_ulong_t)BW_POOL_CAP * sizeof(struct bw_slot *));
        char *bounce = (char *)g_vzalloc_p((bw_ulong_t)BW_MAX_DRAIN_EVT * BW_EVT_SZ);
        char *dbounce = (char *)g_vzalloc_p((bw_ulong_t)BW_MAX_DRAIN_EVT * BW_EVT_SZ);
        if (h && ch && pool && bounce && dbounce) {
            g_hdr = h; g_chunks = ch; g_pool = pool;
            g_bounce = bounce; g_daemon_bounce = dbounce;
            g_dynamic = 1;
        } else {
            if (h) g_vfree_p(h);
            if (ch) g_vfree_p(ch);
            if (pool) g_vfree_p(pool);
            if (bounce) g_vfree_p(bounce);
            if (dbounce) g_vfree_p(dbounce);
        }
    }
    if (!g_dynamic) {
        g_nr_cpus = nr <= 8 ? nr : 8u;
        g_per_cpu = BW_MIN_PER_CPU;
        g_hdr = g_hdr_fb; g_chunks = g_chunks_fb;
        g_pool = g_pool_fb; g_bounce = g_bounce_fb; g_daemon_bounce = g_bounce_fb;
        pr_info("[KPMMON] ring static fallback cpus=%u per_cpu=%u", g_nr_cpus, g_per_cpu);
    }
    for (bw_u32_t i = 0; i < BW_MAX_CPUS; i++) cpu_mpidr_map[i] = 0;
    for (int i = 0; i < 256; i++) cpu_fast[i] = 0xff;

    /* Preallocate initial chunks (no allocation in hook context). */
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) {
        for (bw_u32_t k = 0; k < BW_INIT_CHUNKS_PER_CPU; k++) {
            struct bw_slot *p = chunk_zalloc();
            if (p) { pool_push(p); g_chunks_alloc++; }
            else break;
        }
    }
    pr_info("[KPMMON] ring elastic cpus=%u chunk=%u max_chunks=%u pool=%u dynamic=%d cred=%d cred_off=%u",
            g_nr_cpus, BW_CHUNK_SLOTS, BW_CHUNKS_PER_CPU, (unsigned)g_pool_top, g_dynamic,
            g_writer_cred ? 1 : 0, g_cred_off);

    if (g_filp_open_p) {
        g_stream_file = g_filp_open_p(BW_STREAM_PATH, BW_STREAM_FLAGS, 0600u);
        if ((unsigned long)g_stream_file >= (unsigned long)-4095UL) {
            pr_info("[KPMMON] stream open failed err=%ld",
                    -(long)(unsigned long)g_stream_file);
            g_stream_file = 0;
        }
    }
    if (g_kthread_create_p && g_wake_up_process_p) {
        g_daemon = g_kthread_create_p(bw_daemon_fn, 0, -1, "kpmmond");
        if (g_daemon && (unsigned long)g_daemon >= (unsigned long)-4095UL) {
            pr_info("[KPMMON] stream kthread failed err=%ld",
                    -(long)(unsigned long)g_daemon);
            g_daemon = 0;
        } else if (g_daemon) {
            g_wake_up_process_p(g_daemon);
            pr_info("[KPMMON] stream kthread started file=%s", BW_STREAM_PATH);
        }
    }
    bw_ring_reset();
    __atomic_store_n(&ring_off, 0, __ATOMIC_RELEASE);
}

/* Seq-ordered merge drain into a kernel bounce buffer; returns event count.
 * peek=1 leaves tail untouched (read-only snapshot). */
static bw_ulong_t bw_drain_common(char *kbuf, bw_ulong_t max, int peek, bw_ulong_t *drops_out) {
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
            if (cur[c] >= w) continue;
            struct bw_slot *s = bw_slot_ptr(c, cur[c]);
            bw_u32_t committed = __atomic_load_n(&s->committed, __ATOMIC_ACQUIRE);
            if (!committed || committed != s->ev.seq) {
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
                for (bw_u32_t i = 0; i < sizeof(struct bw_evt) / sizeof(bw_ulong_t); i++)
                    ((bw_ulong_t *)&best_ev)[i] = ((bw_ulong_t *)&s->ev)[i];
            }
        }
        if (blocked || best < 0) break;
        for (bw_u32_t i = 0; i < sizeof(struct bw_evt) / sizeof(bw_ulong_t); i++)
            ((bw_ulong_t *)(kbuf + written * BW_EVT_SZ))[i] =
                ((bw_ulong_t *)&best_ev)[i];
        cur[best]++;
        if (!peek) {
            struct bw_ring_hdr *h = &g_hdr[best];
            bw_ulong_t expected = cur[best] - 1;
            if (!__atomic_compare_exchange_n(&h->tail, &expected, cur[best],
                                             0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                break;
            recycle_chunk((bw_u32_t)best, cur[best]);
        }
        written++;
    }
    if (drops_out) {
        bw_ulong_t d = 0;
        for (bw_u32_t c = 0; c < g_nr_cpus; c++)
            d += __atomic_load_n(&g_hdr[c].drops, __ATOMIC_RELAXED);
        *drops_out = d;
    }
    return written;
}

/* kthread: top up free pool in process context (vzalloc may sleep) and drain
 * committed events to /data/local/tmp/.kpmmonstream. */
static int bw_daemon_fn(void *unused) {
    bw_u32_t ticks = 0;
    while (g_kthread_should_stop_p && !g_kthread_should_stop_p()) {
        if (g_vzalloc_p && g_pool_top < 2u * g_nr_cpus &&
            g_chunks_alloc < g_nr_cpus * BW_CHUNKS_PER_CPU) {
            struct bw_slot *p = chunk_zalloc();
            if (p) { pool_push(p); __atomic_add_fetch(&g_chunks_alloc, 1, __ATOMIC_RELAXED); }
        }
        if (__atomic_load_n(&stream_on, __ATOMIC_ACQUIRE) &&
            g_stream_file && g_kernel_write_p && !__atomic_load_n(&ring_off, __ATOMIC_ACQUIRE)) {
            __atomic_add_fetch(&active_drain, 1, __ATOMIC_SEQ_CST);
            bw_ulong_t n = bw_drain_common(g_daemon_bounce, BW_MAX_DRAIN_EVT, 0, 0);
            if (n) {
                long ret;
                if (g_writer_cred && g_override_creds_p) g_override_creds_p(g_writer_cred);
                ret = g_kernel_write_p(g_stream_file, g_daemon_bounce,
                                       (bw_ulong_t)n * BW_EVT_SZ, &g_stream_pos);
                if (g_writer_cred && g_revert_creds_p) g_revert_creds_p(0);
                __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
                if (ret > 0) {
                    __atomic_add_fetch(&g_stream_bytes, (bw_ulong_t)ret, __ATOMIC_RELAXED);
                    __atomic_add_fetch(&g_daemon_events, n, __ATOMIC_RELAXED);
                    __atomic_add_fetch(&g_daemon_writes, 1, __ATOMIC_RELAXED);
                } else {
                    pr_info("[KPMMON] stream write err=%ld", ret);
                }
                continue;   /* drain more without sleeping */
            }
            __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
        }
        if (g_msleep_interruptible_p) g_msleep_interruptible_p(10);
        if (++ticks >= 1000u) {
            ticks = 0;
            pr_info("[KPMMON] daemon stats events=%lu writes=%lu bytes=%lu pool=%u alloc=%u pool_wait=%lu backlog_wait=%lu",
                    __atomic_load_n(&g_daemon_events, __ATOMIC_RELAXED),
                    __atomic_load_n(&g_daemon_writes, __ATOMIC_RELAXED),
                    __atomic_load_n(&g_stream_bytes, __ATOMIC_RELAXED),
                    (unsigned)g_pool_top, (unsigned)g_chunks_alloc,
                    __atomic_load_n(&g_pool_wait, __ATOMIC_RELAXED),
                    __atomic_load_n(&g_backlog_wait, __ATOMIC_RELAXED));
        }
    }
    return 0;
}

static void do_reset(void) {
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) {
        struct bw_ring_hdr *h = &g_hdr[c];
        for (bw_u32_t ci = 0; ci < BW_CHUNKS_PER_CPU; ci++) {
            struct bw_slot *p = __atomic_load_n(&g_chunks[c * BW_CHUNKS_PER_CPU + ci],
                                                __ATOMIC_ACQUIRE);
            if (p) for (bw_u32_t i = 0; i < BW_CHUNK_SLOTS; i++)
                __atomic_store_n(&p[i].committed, 0, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&h->head, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&h->tail, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&h->drops, 0, __ATOMIC_RELAXED);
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

void bw_stream_set(int on) {
    __atomic_store_n(&stream_on, on ? 1 : 0, __ATOMIC_RELEASE);
    daemon_wake();
    pr_info("[KPMMON] stream=%d", on ? 1 : 0);
}
int bw_stream_on(void) { return __atomic_load_n(&stream_on, __ATOMIC_ACQUIRE); }
bw_ulong_t bw_stream_bytes(void) { return __atomic_load_n(&g_stream_bytes, __ATOMIC_RELAXED); }

void bw_ring_shutdown(void) {
    __atomic_store_n(&ring_off, 1, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    bw_u32_t wait = 0;
    while ((__atomic_load_n(&active_put, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&active_drain, __ATOMIC_ACQUIRE)) && wait < 20000000u) {
        asm volatile("yield" ::: "memory");
        wait++;
    }
    if (g_kthread_stop_p && g_daemon) g_kthread_stop_p(g_daemon);
    g_daemon = 0;
    if (g_stream_file && g_filp_close_p) g_filp_close_p(g_stream_file, 0);
    g_stream_file = 0;
    for (bw_u32_t c = 0; c < g_nr_cpus; c++) {
        for (bw_u32_t ci = 0; ci < BW_CHUNKS_PER_CPU; ci++) {
            bw_u32_t idx = c * BW_CHUNKS_PER_CPU + ci;
            struct bw_slot *p = __atomic_load_n(&g_chunks[idx], __ATOMIC_ACQUIRE);
            if (p) { __atomic_store_n(&g_chunks[idx], 0, __ATOMIC_RELEASE); pool_push(p); }
        }
    }
    for (bw_u32_t i = 0; i < g_pool_top; i++) {
        if (g_dynamic && g_vfree_p && g_pool[i]) g_vfree_p(g_pool[i]);
        g_pool[i] = 0;
    }
    g_pool_top = 0; g_chunks_alloc = 0;
    if (g_dynamic && g_vfree_p) {
        g_vfree_p(g_chunks); g_vfree_p(g_pool); g_vfree_p(g_bounce);
        if (g_daemon_bounce != g_bounce) g_vfree_p(g_daemon_bounce);
        g_vfree_p(g_hdr);
    }
    g_hdr = 0; g_chunks = 0; g_pool = 0; g_bounce = 0; g_daemon_bounce = 0; g_dynamic = 0;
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
    struct bw_ring_hdr *h = g_hdr;
    if (h) {
        bw_u32_t c = cur_cpu();
        if (c < g_nr_cpus) __atomic_add_fetch(&h[c].drops, 1, __ATOMIC_RELAXED);
    }
}

static inline bw_ulong_t daif_save(void) {
    bw_ulong_t f;
    asm volatile("mrs %0, daif" : "=r"(f) :: "memory");
    asm volatile("msr daifset, #2" ::: "memory");
    return f;
}
static inline void daif_restore(bw_ulong_t f) {
    asm volatile("msr daif, %0" :: "r"(f) : "memory");
}

/* v7.0: elastic backlog. Only when the whole per-CPU chunk window is full
 * (kthread drain slower than writers) we wake kthread and wait for space —
 * no event is dropped. */
static bw_ulong_t bw_reserve_seq(struct bw_ring_hdr *h, bw_u32_t *seq_out) {
    bw_u32_t spins = 0;
    for (;;) {
        bw_ulong_t w = __atomic_load_n(&h->head, __ATOMIC_RELAXED);
        bw_ulong_t t = __atomic_load_n(&h->tail, __ATOMIC_ACQUIRE);
        if (w - t < BW_MAX_BACKLOG) break;
        __atomic_add_fetch(&g_backlog_wait, 1, __ATOMIC_RELAXED);
        daemon_wake();
        asm volatile("yield" ::: "memory");
        if (++spins > 20000000u) { *seq_out = 0; return (bw_ulong_t)-1; }
    }
    bw_ulong_t f = daif_save();
    bw_u32_t seq = __atomic_add_fetch(&evt_seq, 1, __ATOMIC_RELAXED);
    bw_ulong_t w = __atomic_fetch_add(&h->head, 1, __ATOMIC_ACQ_REL);
    daif_restore(f);
    /* preemption between the pre-check and fetch_add could let head overrun
     * the chunk window; roll back with CAS so chunk index never wraps onto a
     * live chunk. */
    if (w - __atomic_load_n(&h->tail, __ATOMIC_ACQUIRE) >= BW_MAX_BACKLOG) {
        bw_ulong_t exp = w + 1;
        if (__atomic_compare_exchange_n(&h->head, &exp, w, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            *seq_out = 0;
            return (bw_ulong_t)-1;
        }
    }
    *seq_out = seq;
    return w;
}

static void bw_publish(bw_u32_t cpu, bw_ulong_t w, const struct bw_evt *ev) {
    struct bw_slot *s = bw_slot_ptr(cpu, w);
    bw_copy_evt(&s->ev, ev);
    __atomic_store_n(&s->committed, ev->seq, __ATOMIC_RELEASE);
}

static void bw_dedup_invalidate(struct bw_ring_hdr *h, bw_u32_t slot) {
    for (int i = 0; i < BW_DEDUP_SLOTS; i++)
        if (h->dedup[i].hash && h->dedup[i].slot == slot) h->dedup[i].hash = 0;
}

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
    __atomic_add_fetch(&active_put, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ring_off, __ATOMIC_SEQ_CST) || !g_hdr || !g_chunks) goto out;
    if (!bw_fuse_ok()) goto out;
    if (!(bw_stage_mask() & stage)) goto out;
    uid = (bw_u32_t)bw_hook_getuid();
    if (!bw_hook_uid_wanted(uid, type)) goto out;
    if (!bw_filter_ok(uid, type, data, len)) goto out;

    bw_u32_t cpu = cur_cpu();
    struct bw_ring_hdr *h = &g_hdr[cpu];
    /* v7.0: high-water priority admission and fixed-capacity drop-new removed;
     * backpressure is handled by elastic chunk pool + kthread drain. */
    if (type == 40) {
        if (__atomic_add_fetch(&cap_caller, 1, __ATOMIC_RELAXED) > BW_CALLER_CAP) goto out;
    } else if (type == 41) {
        if (__atomic_add_fetch(&cap_stack, 1, __ATOMIC_RELAXED) > BW_STACK_CAP) goto out;
    } else if (type == 30) {
        if (__atomic_add_fetch(&cap_pathret, 1, __ATOMIC_RELAXED) > BW_PATHRET_CAP) goto out;
    } else if (type == 37 || type == 38 || type == 39) {
        if (__atomic_add_fetch(&cap_newhook, 1, __ATOMIC_RELAXED) > BW_NEWHOOK_CAP) goto out;
    }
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
        struct bw_slot *s = bw_slot_ptr(cpu, dd->seq);
        if (s->ev.seq != dd->seq || s->ev.type != type) { dd->hash = 0; continue; }
        bw_u16_t n = ++s->ev.n;
        if ((n & 127) == 0) {
            bw_u32_t nseq = 0;
            bw_ulong_t w = bw_reserve_seq(h, &nseq);
            if (w != (bw_ulong_t)-1) {
                struct bw_evt ev;
                bw_copy_evt(&ev, &s->ev);
                bw_dedup_invalidate(h, (bw_u32_t)(w & (BW_CHUNK_SLOTS - 1)));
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
        bw_dedup_invalidate(h, (bw_u32_t)(w & (BW_CHUNK_SLOTS - 1)));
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
        h->dedup[di].slot = (bw_u32_t)(w & (BW_CHUNK_SLOTS - 1));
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

/* host-driven drain/peek (128B wire format unchanged) */
bw_ulong_t bw_ring_drain(char *ubuf, bw_ulong_t count, int peek, bw_ulong_t *drops_out) {
    __atomic_add_fetch(&active_drain, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ring_off, __ATOMIC_SEQ_CST) || !g_hdr || !g_chunks || !g_bounce) {
        __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
        return 0;
    }
    bw_ulong_t max = count / BW_EVT_SZ;
    if (max > BW_MAX_DRAIN_EVT) max = BW_MAX_DRAIN_EVT;
    bw_ulong_t n = bw_drain_common(g_bounce, max, peek, drops_out);
    if (n && bw_hook_copy_to_user(ubuf, g_bounce, n * BW_EVT_SZ) != 0) n = 0;
    __atomic_sub_fetch(&active_drain, 1, __ATOMIC_RELEASE);
    return n * BW_EVT_SZ;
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
bw_u32_t bw_per_cpu_n(void) { return BW_MAX_BACKLOG; }
bw_u32_t bw_reset_gen(void) { return __atomic_load_n(&reset_gen, __ATOMIC_ACQUIRE); }
