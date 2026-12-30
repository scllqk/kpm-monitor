/* kpm-monitor v6.0.0 — kernel-side entry filter (zero-lock hot path)
 * Borrowed from stackplz user/module/syscall.go: pid/tid/uid/comm/syscall/arg
 * whitelists are pushed into kernel maps and evaluated before any event buffer
 * is touched. Here ctl0 publishes rules once; the hot path does atomic loads.
 */
#pragma once
#include <bw_ring.h>

#define BW_UID_SILENT 0xFFFFFFFFu
#define BW_FLT_PATH_N  16
#define BW_FLT_PATH_LEN 64

int  bw_filter_silent(void);
bw_u32_t bw_filter_uid(void);
void bw_filter_set_uid(bw_u32_t uid);
int  bw_filter_ok(bw_u32_t uid, bw_u16_t type, const char *data, int len);
void bw_filter_ctl(const char *args);   /* called by bbw_ctl for pid=/comm=/path=/fltclear */
void bw_filter_reset(void);             /* clear dynamic rules (uid untouched) */
