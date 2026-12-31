/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include <common.h>
#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "watch.h"

KPM_NAME("kpm-monitor");
KPM_VERSION("7.11.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("ScllQk");
KPM_DESCRIPTION("App syscall 只读监视器：per-CPU 无锁 ring、内核入口过滤、路径/fd/网络/信号事件、崩溃倒推");

static long kpm_init(const char *args, const char *event,
                     void *__user reserved) {
    pr_info("kpm-monitor v7.11.0 init");
    bbw_install();
    return 0;
}
static long kpm_ctl0(const char *args, char *__user out_msg, int outlen) {
    char buf[64];
    buf[0] = 0;
    if (args && *args) bbw_ctl(args, buf, sizeof(buf));
    else { buf[0] = 'o'; buf[1] = 'k'; buf[2] = 0; }
    compat_copy_to_user(out_msg, buf, kf_strlen(buf) + 1);
    return 0;
}
static long kpm_exit(void *__user reserved) {
    pr_info("kpm-monitor exit");
    bbw_uninstall();
    return 0;
}
KPM_INIT(kpm_init);
KPM_CTL0(kpm_ctl0);
KPM_EXIT(kpm_exit);