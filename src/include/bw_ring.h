/* kpm-monitor v7.0.0 — per-CPU lock-free elastic chunk ring + kthread stream drain (128B wire format unchanged)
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
#pragma once

typedef unsigned long bw_ulong_t;
typedef unsigned short bw_u16_t;
typedef unsigned int   bw_u32_t;
typedef unsigned char  bw_u8_t;

#define BW_EVT_SZ       128
#define BW_PAYLOAD      88
#define BW_TOTAL_EVT    8192u       /* fixed total event budget */
#define BW_MAX_CPUS     32u
#define BW_MIN_PER_CPU  256u
#define BW_MAX_PER_CPU  2048u
#define BW_PER_CPU_DEFAULT 2048u
#define BW_CHUNK_SLOTS  1024u          /* v7.0: 弹性 chunk 池，每块 1024*132B = 132KB */
#define BW_CHUNKS_PER_CPU 64u          /* 每 CPU 最多 64 块 = 8MB；8T 8CPU 上限 64MB */
#define BW_INIT_CHUNKS_PER_CPU 4u      /* init 预分配 4 块/CPU = 4MB */
#define BW_DEDUP_SLOTS  64

#define BW_ARM_MAX_COMMIT 1000000u
#define BW_ARM_MAX_RAW    4000000u
#define BW_SIG_CAP_KILL   256u
#define BW_SIG_CAP_EXIT   256u
#define BW_CLONE_CAP_THR  512u
#define BW_DROP_CLASSES   8

#define BW_STAGE_CORE     1u
#define BW_STAGE_PROC     2u
#define BW_STAGE_EXTRA    4u
#define BW_STAGE_COMPAT   8u
#define BW_STAGE_ALL      0xFu

struct bw_evt {
    bw_ulong_t ts;
    bw_u32_t uid;
    bw_u32_t pid;
    bw_u32_t seq;
    bw_u16_t type;
    bw_u16_t n;
    char comm[16];
    char data[BW_PAYLOAD];
};

/* callbacks implemented by watch.c */
extern long bw_hook_getuid(void);
extern long bw_hook_getpid(void);
extern bw_ulong_t bw_hook_now(void);       /* cntvct_el0 */
extern bw_u32_t bw_hook_cntfrq(void);      /* cntfrq_el0 */
extern int bw_hook_uid_wanted(bw_u32_t uid, bw_u16_t type);
extern void bw_hook_fill_comm(struct bw_evt *e);
extern bw_u16_t bw_hook_disp_n(bw_u16_t type, const char *data, int len,
                               bw_u16_t n, bw_u32_t pid);
extern long bw_hook_copy_to_user(void *dst, const void *src, bw_ulong_t len);

/* ring lifecycle / control */
void bw_ring_init(void);
void bw_ring_shutdown(void);
void bw_stream_set(int on);
int  bw_stream_on(void);
bw_ulong_t bw_stream_bytes(void);
void bw_ring_reset(void);
int  bw_evt_put(bw_u16_t type, const char *data, int len, bw_u16_t stage);
bw_ulong_t bw_ring_drain(char *ubuf, bw_ulong_t count, int peek, bw_ulong_t *drops_out);

void bw_fuse_reset(void);          /* also resets freeze/stop_reason (rule 23) */
bw_u32_t bw_ring_seq(void);
bw_ulong_t bw_ring_head_total(void);
bw_ulong_t bw_ring_drops_total(void);
bw_u32_t bw_fuse_commit(void);
bw_u32_t bw_fuse_events(void);
int  bw_fuse_tripped(void);
bw_ulong_t bw_fuse_drop(void);
bw_ulong_t bw_prio_drop(void);
bw_u32_t bw_cap_caller(void);
bw_u32_t bw_cap_stack(void);
bw_u32_t bw_cap_pathret(void);
bw_ulong_t bw_drop_class(int idx);
bw_u32_t bw_cpu_count(void);
bw_u32_t bw_per_cpu_n(void);
bw_u32_t bw_reset_gen(void);
int  bw_stage_mask(void);
void bw_set_stage(int mask);
int  bw_frozen(void);
int  bw_freeze_on_kill(void);
void bw_set_freeze_on_kill(int on);
const char *bw_stop_reason(void);