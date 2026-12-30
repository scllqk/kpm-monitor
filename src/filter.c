/* kpm-monitor v6.0.0 — dynamic kernel-side entry filter */
#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>

#include <bw_ring.h>
#include <bw_filter.h>

extern void bw_hook_comm(char *out, int len);
extern void bw_hook_fd_path(bw_u32_t pid, int fd, char *out, int outlen);

static volatile bw_u32_t target_uid = BW_UID_SILENT;
static volatile bw_u32_t flt_pid = 0;             /* 0 = disabled */
static volatile bw_u32_t flt_sig_from_uid = 0xFFFFFFFFu; /* 0xFFFFFFFF = disabled */
static volatile bw_u32_t flt_sig_to_pid = 0;      /* 0 = disabled */
static volatile bw_u32_t flt_sig_num = 0;         /* 0 = disabled */
static volatile int flt_comm_on = 0;
static char flt_comm[16];
static volatile int flt_path_n = 0;
static struct { volatile int active; char pat[BW_FLT_PATH_LEN]; } flt_path[BW_FLT_PATH_N];

static bw_u32_t parse_u32(const char *s) {
    bw_u32_t v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (bw_u32_t)(*s - '0'); s++; }
    return v;
}

int bw_filter_silent(void) {
    return __atomic_load_n(&target_uid, __ATOMIC_ACQUIRE) == BW_UID_SILENT;
}

bw_u32_t bw_filter_uid(void) {
    return __atomic_load_n(&target_uid, __ATOMIC_ACQUIRE);
}

void bw_filter_set_uid(bw_u32_t uid) {
    __atomic_store_n(&target_uid, uid, __ATOMIC_RELEASE);
}

void bw_filter_reset(void) {
    __atomic_store_n(&flt_pid, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&flt_sig_from_uid, 0xFFFFFFFFu, __ATOMIC_RELEASE);
    __atomic_store_n(&flt_sig_to_pid, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&flt_sig_num, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&flt_comm_on, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 16; i++) flt_comm[i] = 0;
    for (int i = 0; i < BW_FLT_PATH_N; i++) {
        __atomic_store_n(&flt_path[i].active, 0, __ATOMIC_RELEASE);
        flt_path[i].pat[0] = 0;
    }
    __atomic_store_n(&flt_path_n, 0, __ATOMIC_RELEASE);
}

void bw_filter_ctl(const char *args) {
    if (!args || !*args) return;
    if (args[0] == 'p' && args[1] == 'i' && args[2] == 'd' && args[3] == '=') {
        bw_u32_t v = parse_u32(args + 4);
        __atomic_store_n(&flt_pid, v, __ATOMIC_RELEASE);
        pr_info("[KPMMON] filter pid=%u", v);
        return;
    }
    if (args[0] == 'c' && args[1] == 'o' && args[2] == 'm' && args[3] == 'm' && args[4] == '=') {
        const char *s = args + 5;
        int k = 0;
        while (k < 15 && s[k]) { flt_comm[k] = s[k]; k++; }
        flt_comm[k] = 0;
        __atomic_store_n(&flt_comm_on, k > 0, __ATOMIC_RELEASE);
        pr_info("[KPMMON] filter comm=%s", flt_comm);
        return;
    }
    if (args[0] == 'p' && args[1] == 'a' && args[2] == 't' && args[3] == 'h' && args[4] == '=') {
        const char *s = args + 5;
        if (s[0] == '-') { bw_filter_reset(); pr_info("[KPMMON] filter path cleared"); return; }
        int slot = __atomic_load_n(&flt_path_n, __ATOMIC_RELAXED);
        slot = slot % BW_FLT_PATH_N;
        int k = 0;
        while (k < BW_FLT_PATH_LEN - 1 && s[k]) { flt_path[slot].pat[k] = s[k]; k++; }
        flt_path[slot].pat[k] = 0;
        __atomic_store_n(&flt_path[slot].active, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&flt_path_n, slot + 1, __ATOMIC_RELAXED);
        pr_info("[KPMMON] filter path[%d]=%s", slot, flt_path[slot].pat);
        return;
    }
    if (args[0] == 'f' && args[1] == 'l' && args[2] == 't' && args[3] == 'c') {
        bw_filter_reset();
        pr_info("[KPMMON] filters cleared");
        return;
    }
    /* SignalTracer-inspired signal axes: sig_from=UID / sig_to=PID / sig=NUM */
    if (args[0] == 's' && args[1] == 'i' && args[2] == 'g') {
        const char *eq = args;
        while (*eq && *eq != '=') eq++;
        if (*eq == '=') {
            bw_u32_t v = parse_u32(eq + 1);
            const char *key = args;
            int klen = (int)(eq - args);
            if (klen == 9 && args[3] == '_' && args[4] == 'f') { /* sig_from= */
                __atomic_store_n(&flt_sig_from_uid, v, __ATOMIC_RELEASE);
                pr_info("[KPMMON] filter sig_from_uid=%u", v);
            } else if (klen == 7 && args[3] == '_' && args[4] == 't') { /* sig_to= */
                __atomic_store_n(&flt_sig_to_pid, v, __ATOMIC_RELEASE);
                pr_info("[KPMMON] filter sig_to_pid=%u", v);
            } else if (klen == 3) { /* sig= */
                __atomic_store_n(&flt_sig_num, v, __ATOMIC_RELEASE);
                pr_info("[KPMMON] filter sig=%u", v);
            }
        }
    }
}

static int str_sub(const char *p, int plen, const char *pat) {
    int al = 0;
    while (pat[al]) al++;
    if (!al) return 1;
    int lim = plen > 0 ? plen - al : BW_FLT_PATH_LEN - al;
    if (lim < 0) lim = 0;
    for (int i = 0; i <= lim; i++) {
        int k = 0;
        while (k < al && p[i + k] && p[i + k] == pat[k]) k++;
        if (k == al) return 1;
        if (plen > 0 && p[i] == 0) break;
    }
    return 0;
}

int bw_filter_ok(bw_u32_t uid, bw_u16_t type, const char *data, int len) {
    /* Signal axes apply to signal events; exit/lifecycle always bypass to keep "who killed". */
    if (type >= 9 && type <= 14) {
        bw_u32_t fu = __atomic_load_n(&flt_sig_from_uid, __ATOMIC_ACQUIRE);
        if (fu != 0xFFFFFFFFu && uid != fu) return 0;
        bw_u32_t tp = __atomic_load_n(&flt_sig_to_pid, __ATOMIC_ACQUIRE);
        bw_u32_t sn = __atomic_load_n(&flt_sig_num, __ATOMIC_ACQUIRE);
        if (data && len >= 12 && (tp || sn)) {
            int target_pid, sig;
            for (int z = 0; z < 4; z++) ((char *)&target_pid)[z] = data[z];
            for (int z = 0; z < 4; z++) ((char *)&sig)[z] = data[8 + z];
            if (tp && target_pid != (int)tp) return 0;
            if (sn && sig != (int)sn) return 0;
        }
        return 1;
    }
    if (type == 12 || type == 18 || type == 15) return 1;

    bw_u32_t pidf = __atomic_load_n(&flt_pid, __ATOMIC_ACQUIRE);
    if (pidf && (bw_u32_t)bw_hook_getpid() != pidf) return 0;
    if (__atomic_load_n(&flt_comm_on, __ATOMIC_ACQUIRE)) {
        char comm[16];
        bw_hook_comm(comm, sizeof(comm));
        int same = 1;
        for (int i = 0; i < 16; i++) {
            if (flt_comm[i] != comm[i]) { same = 0; break; }
            if (!flt_comm[i]) break;
        }
        if (!same) return 0;
    }
    /* R3: path whitelist covers path events AND sampling events (via registered fd path). */
    int nt = __atomic_load_n(&flt_path_n, __ATOMIC_ACQUIRE);
    if (nt > 0) {
        const char *p = 0;
        int plen = 0;
        char fdpath[64];
        if ((type >= 1 && type <= 5) || type == 22 || type == 24) {
            p = data; plen = len == 0 ? BW_FLT_PATH_LEN : len;
        } else if (type == 30) {
            p = data + 16; plen = len > 16 ? len - 16 : 0;
        } else if (type == 40) {
            p = data + 24; plen = len > 24 ? len - 24 : 0;
        } else if ((type >= 25 && type <= 29) || type == 36) {
            if (data && len >= 4) {
                int fd;
                for (int z = 0; z < 4; z++) ((char *)&fd)[z] = data[z];
                bw_hook_fd_path((bw_u32_t)bw_hook_getpid(), fd, fdpath, sizeof(fdpath));
                p = fdpath; plen = 0;
            }
        }
        if (p) {
            int matched = 0, cnt = nt < BW_FLT_PATH_N ? nt : BW_FLT_PATH_N;
            for (int i = 0; i < cnt; i++) {
                if (!__atomic_load_n(&flt_path[i].active, __ATOMIC_ACQUIRE)) continue;
                if (str_sub(p, plen, flt_path[i].pat)) { matched = 1; break; }
            }
            if (!matched) return 0;
        } else return 0;
    }
    return 1;
}
