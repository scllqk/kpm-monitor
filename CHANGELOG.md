# Changelog

kpm-monitor 版本历史。当前版本见 README。

> **当前版本 v7.0.1（2026-12-31，分支 `perf-percpu-ring`）**：8T/Mystic 4.19 真机全功能测试
> **81/81 PASS**（tests/e2e_kpmmon.py：加载/ABI/30 hook、selftest、ctl0 控制面、uid/pid/comm/path/
> sig 过滤、stage 1/3/7、peek/dump/ACL、11 类事件逐项触发（含 syscall_probe 触达 personality/
> ptrace/mincore/kcmp/pidfd/sigqueue/tkill/tgkill/prctl/statx/sendto）、freeze_on_kill、单核与
> 多核洪泛 drop-new、真实 App 启动 STACK 7 帧、解码器 9 种模式、kpmmon.py 全部子命令、
> 卸载 rc=0 无 Oops）；另行 5 轮 4 核 pin 洪泛 seq 乱序 0 次。未配置任何开机自启。

- 7.12.0（2026-12-31，**四硬边界收口**）：① **满环 drop-oldest + seqlock**：`bw_reserve_seq` 满环时 CAS 推进 tail 覆盖最旧槽（计入 drops/prio 之外独立覆盖计数），`bw_publish` 先清 committed 再写事件最后发布 seq，drain 复制后二次校验 committed 防撕裂；批量 flood 120000×open/read/close（单核 384659 次准入）真机 `seq=head=384659`、环满继续推进、dump 取回 65552 条解码正常、0 Oops、无重启。② **取消采样/信号类终身硬上限**：移除 ring 内 caller/stack/pathret/newhook/sig/clone 终身 cap 拒绝、移除 `full` 全局 200KB 上限与 read/proc/pread 采样 cap 计数门、移除 fuse 熔断门（保留统计字段）；环满由覆盖 + 75% 高水位优先准入兜底。③ **跨文件 seq 回绕**：`load_events` 按首事件 ts 排序多 dump 文件，用最近 2^32 对齐各文件 seq 后合并去重；unit test 覆盖反序两文件跨 0xFFFFFFF0→3。④ **内容抓取回退**：`dump/watch` fetch 在路径 dd 失败/为空时回退 `/proc/<pid>/fd/<fd>`（已 unlink 但 fd 仍开也能抓）；仍依赖 root/adb。⑤ 回归全 PASS（`found=70 installed=70 compat=1/18 extra=1/39`，向量读/内容抓取 sha256 一致）；CI `52926881183` 双绿。

- 7.11.0（2026-12-31，**删除无符号项 + 栈/内容/环/seq 四项硬边界修复**）：① 删除本内核无符号的 `openat2`（无符号）与 `kcmp`（CONFIG_CHECKPOINT_RESTORE=n 返回 ENOSYS）：移除内核钩子/`BW_OPENAT2`/`BW_KCMP`/`on_kcmp`、宿主 T 与解码（保留 23/25 与 40 编号空洞）、e2e 期望、README；真机 `found=70 miss=0 installed=70 compat_hooks=18`。② **栈回溯**：`STACK(41)` 7 帧 + 新 `STACK_EXT(69)` 续 10 帧（宿主机 `read_events` 合并成最多 17 帧）；FP 链不足 7 帧就 SP-scan 合并去重（不再只在 <2 触发）；`--maps` 时宿主自动按可执行映射过滤候选帧并重算 count；真机 129 个 STACK 事件、最大 17 帧、63 个 STACK_EXT 合并。③ **无用户 buffer 内容**：新增 `CONTENT_RANGE(70)`（fd/op/offset/len/path[64]，op=sendfile/splice/copy_file_range/mmap）；内核钩子在 after 发元数据（NULL offset 用 `struct file.f_pos` 偏移 0x80 BTF 核对值），宿主 `kpmmon.py dump/watch` 自动 `dd iflag=skip_bytes,count_bytes` 抓取并按连续范围合并，生成合成 `FULL_META+READ_FULL`（sid 0x40000000|n）附回 dump；`--no-fetch` 可关；真机四模式均 `bytes=100000 sha256=9192c25b734fcbad`。④ **ring 高水位优先准入**：`used >= 75%` 时仅放 CORE/PROC（class<=4），采样/低价值噪声提前丢弃计入 `prio_drop`；满环仍 drop-new。⑤ **seq 回绕**：宿主 `read_events` 单文件内 seq 倒退 >1G 视为回绕 +2^32（合成 seq >=0xF0000000 不参与）；跨文件回绕仍未建模。⑥ `tools/p2_probe_vec.c` 加 sendfile/copyrange/splice/mmap/pvmw 模式；`device_regression.sh` 增 content-range 四模式断言；unit tests 8 项全过；CI `52921004709` 双绿；真机回归全 PASS（`compat=1/18 extra=1/39`，卸载 rc=0 无重启）。

- 7.10.0（2026-12-31，**8T 完美化：向量读全量内容流 + execveat/process_vm_writev + 全路径元数据 + 竞态修复 + 回归全覆盖**）：① **向量读全量内容流**：`on_readv/preadv/preadv2`（含 compat）新增 after 全量采集，解析用户 iovec（64 位 16B/32 位 8B 元素）分段读 buffer 发 `READ_FULL`；`readv` 顺序偏移、`preadv/preadv2` 用显式 offset（`preadv` 内核 5 参 `(fd,vec,vlen,pos_l,pos_h)`、`preadv2` 6 参再加 `flags`，pos 由 `pos_l|pos_h<<32` 合成）；真机 100000B 文件三种模式重组 `sha256=9192c25b734fcbad` 与原文件一致。② **FULL_META 全路径**：`on_read_after` 从 fd 表取完整路径（哈希与 before 一致才采用）写入 FULL_META，不再截 47 字符；`full_capture` 发 meta 后回锁校验 `gen`，修掉并发换文件漏 meta 窗口。③ **新钩子**：`sys_execveat` + `__arm64_compat_sys_execveat`（路径 arg1 发 EXECVE）、`sys_process_vm_writev` + compat（新事件 68 `PROCVMWRITE`，复用 PROCVMREAD 载荷/解码，归 EXTRA）；真机 `found=69 miss=0 installed=69 arm64sys=54 compat_hooks=18 extra=1/40`。④ `ctl0 extra` 切换加 `extra_toggle_busy` CAS 防并发重入；30 轮 0↔1 切换压测无 Oops。⑤ 回归脚本 `tools/device_regression.sh` 增可选探针参数：32 位探针（`[32b]`/PREAD/GETDENTS/DIRENT/execveat）、`extra=0/1` 事件面检查、向量读 sha 校验、`PROCVMWRITE` 检查；`tools/p2_probe_vec.c` 新探针。真机 PASS：`compat=1/18 extra=1/40`、72 条 `[32b]` 事件、`pvmw PROCVMWRITE pid=18439 liovcnt=1 riovcnt=1`，卸载 rc=0 `v7.10.0 exit seq=263 drops=0` 无重启。CI `52916305634` 双 job 绿。

- 7.0.9（2026-12-31，**剩余方向全部补齐：32 位事件打标 / compat open+getdents / extra 解钩降开销 / watch 断档告警+过滤**）：① **compat 事件打标**：`bw_evt_put` 写事件头时按 `TIF_32BIT`（bit22，`current` 偏移 0 的 thread_info.flags，`CONFIG_THREAD_INFO_IN_TASK=y`）给 `type` 置 bit15；宿主 `kpmmon_show.py` 解析掩码 `typ & 0x7fff` 并在行尾打 `[32b]`、JSONL 写 `"compat": true`、summary 加 `32-bit compat events: N`。实测 32 位探针全部事件带 `[32b]`（含共享 native 包装的 CLOSE/MMAP/SOCKET 等），64 位任务无标记。② **新增 compat 钩子**：`__arm64_compat_sys_open`（旧 3 参 open → 复用 OPENAT 事件 + on_openat_after 登记 fd）与 `__arm64_compat_sys_getdents`（旧 linux_dirent 布局 ino4/off4/reclen2@8/name@10，after 解析出 DIRENT）；compat 总数 16，真机 `found=67 miss=0 installed=67 compat_hooks=16`。③ **`ctl0 extra=0|1` 性能开关**：解钩/重挂 38 个 EXTRA 类 syscall 钩子（`unhook`/`hook_wrap`），CORE/PROC 保持在线；`status` 加 `extra=on/active`。同机 5 轮中位数（arm uid=99999 仅测钩子开销、不落事件）：未加载 read8 330.6 / fcntl 233.2 / ioctl 300.7 ns/op；extra=1 read8 398.8 / fcntl 330.3 / ioctl 374.7；extra=0 read8 403.0 / fcntl 233.4 / ioctl 301.8（EXTRA syscall 回到基线，read 仍付 CORE 钩子 ~70ns）。并发 cat 循环下 10 次 0↔1 切换压测无 Oops/重启；extra=0 时探针 MMAP/MPROTECT/IOCTL/FCNTL/PREAD/READV/GETSOCKOPT/PTRACE 事件消失，extra=1 恢复。④ **`watch` 强化**：`--filter REGEX` 只输出匹配行；每轮打印 `seq=lo..hi n=N`，检测 seq 断档并告警 `!! seq gap=G`，Ctrl-C 汇总 `events=/seq_gap=`；`tools/bench_syscall.c` 增加 fcntl/ioctl 两段。⑤ 修 `stage_of()` 漏掉 FULL_META(67) 归 EXTRA 的遗留（写回 <=67）。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：回归脚本 PASS（compat=1/16 extra=1/38，full cap 断言通过），卸载 rc=0 `v7.0.9 exit seq=1888 drops=0`，无重启；CI `52911350105` 双 job 绿。

- 7.0.8（2026-12-31，**v7.0.8 收尾：FULL_META 元数据 + 精确截断 + aarch32 pread64 + per-CPU drops**）：① 新增事件 67 `FULL_META`（`fd(4)|stream(4)|path[80]`，新流/换文件首块前发一次），宿主 `--read` 优先按流取路径、`--profile` 流段显示 `path=`；② `full_capture` 在**正好到达 `fullcap`** 时立即发截断标记（不再依赖下一次 read），此前满 cap 后无后续读取时宿主看不到 `[TRUNCATED]`；③ 补第 14 个 compat 钩子 `__arm64_compat_sys_aarch32_pread64`（BW_PREAD 参数事件 + 复用 pread after 采样），offset 按 EABI 偶寄存器对齐从 `r4:r5` 取（`r3` 是填充）；④ `status` 新增 `fmeta=` 与 `drop_cpu=`（前 8 核 drops 分核值）；⑤ `device_regression.sh` 增 `full=1` cap 测试（建 128KB 文件→fullpath/fullcap/full=1→dd→断言 `bytes=65536`+`[TRUNCATED]`+`path=`）；`p2_probe32.c` 增 libc `pread` 与裸 `syscall(180,...)` 双验证。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：`resolve summary found=65 installed=65 compat_hooks=14`；回归脚本 PASS（`=== pid=6561 fd=3 stream=1 path=/data/local/tmp/reg_full.bin chunks=1024 bytes=65536 sha256=de2f256064a0af79 ===`）；armv7 探针 `PREAD fd=3 count=64 offset=4096` ×2（libc 与裸 syscall 一致）、STACK `mode=sp-scan count=7`；卸载 rc=0 `v7.0.8 exit seq=91 head=91 drops=0`，无重启。CI `52908459574` 双 job 绿（中间修复 `on_read_after` 路径参数与 compat 表字段错位两处编译错）。

- 7.0.7（2026-12-31，**P2 收尾：32 位 compat 钩子 + SP-scan 栈兜底强化 + kpmmon.py watch/auto-su**）：① 32 位 AArch32 compat：新增 13 个 `__arm64_compat_sys_*` 钩子（openat/execve/fcntl/fcntl64/ioctl/getsockopt/readv/preadv/preadv2/process_vm_readv/ptrace/newfstatat/aarch32_mmap2，符号缺失 optional 跳过），复用同类型事件/解码器；`ctl0 compat=0|1` 开关，`status` 加 `compat=on/installed`；真机 `resolve summary found=64 miss=0 installed=64 arm64sys=53 compat_hooks=13`，armv7 静态探针检出 OPENAT/READV/PREADV/IOCTL/FCNTL/GETSOCKOPT/PTRACE(+RET)/MMAP/PROC_READ 等事件，`compat=0` 时这些事件消失（共享 native 包装的 CLOSE/MPROTECT/SOCKET/KILL 仍在）。② STACK：FP 链不足 2 帧即触发 SP-scan 且扫描窗口 512B→2KB；接受 ARM32/Thumb 2B 对齐地址（bit0 归一化），compat 任务从 `pt_regs.regs[11/13/14]` 取 fp/sp/lr；armv7 探针 STACK 由 `mode=fp count=0` 变为 `mode=sp-scan count=7`。③ `kpmmon.py`：`adb shell` 非 root 时自动 `su -c`（`--no-su` 关闭），新增 `watch [--interval/--mode/--max]` 持续增量 dump+实时解码与 `compat 0|1` 子命令；`tools/p2_probe32.c` 32 位探针。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：卸载 rc=0 `v7.0.7 exit seq=109 head=109 drops=0`，无重启。CI `52905850001` 双 job 绿，`tools/test_kpmmon.py` 全过（含 compat/watch 用例）。

- 7.0.6（2026-12-31，**P1 收尾：宿主解码/路径/截断标记 + 开销基线 + 回归脚本**）：① 内核 `full_capture` 改用**完整路径哈希**（data1 低32=fd、bits32..62=fnv1a(path) 31位、bit63=full 过滤命中）作为流归属键，解决超长路径前 47 字符相同串流；流达 `fullcap` 时发一条 len=0、flags bit31 置位的 `READ_FULL` 截断标记（每流一次）；`fd_path_lookup` 反查结果写回 fd 表，后续 read 不再重复 `d_path`。② 宿主 `--read` 从 READ/CLOSE 事件关联路径，表头输出 `path= chunks= bytes= sha256=`，检测 offset 空洞输出 `[GAP]`、截断输出 `[TRUNCATED] fullcap reached at off=N`；`--profile` 增加 `-- full content streams (READ_FULL) --` 段（每流 chunks/bytes/[CAP]）。③ 新增 `tools/device_regression.sh`（load→resolve→selftest→arm/trigger→dump→unload→panic_on_oops/kpm list 检查，真机实测 PASS）。④ 新增 `tools/bench_syscall.c` 开销基线：read(8B) 未加载 189.9ns/op → 加载并 arm uid=10167 262.0ns/op（+72ns，/dev/null 极简 syscall 上 +38%）→ full=1 275.1ns/op；未挂钩的 getpid 96–101ns/op 无变化。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：`fullpath=fulltest fullcap=65536` 下 `--read` 输出 `path=/data/local/tmp/fulltest.bin chunks=1024 bytes=65536 sha256=9e0d31bdb1177aa0` + `[TRUNCATED] fullcap reached at off=65536`，`--profile` 列出 `[CAP]` 流；卸载 rc=0，无重启。CI `52903612302` 双 job 绿，`tests/test_v702.py` 4/4。

- 7.0.5（2026-12-31，**P1 full=1 运行时过滤 + 独占内容模式**）：`ctl0` 新增 `fullpath=<子串>`、`fullpid=<pid>`、`fullcap=<bytes>`（1024–4MB，0 复位默认 256KB）三个过滤器，`status` 增加 `fullcfg=on/pid/cap/sub ffds=活跃 fd 数`；`full=1` 改为**独占内容模式**（跳过旧 `READS`/`READ_SAMPLE`/`PROC_READ` 采样，避免同一份内容重复入库），`clear` 同时重置 `full_table` 与 `readfull` 计数。`kpmmon.py` 增加 `full`/`fullpath`/`fullpid`/`fullcap` 子命令。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：`fullpath=fulltest fullcap=65536` 下 192KB 文件被精确截到 65536B（1024 块，sha256 与文件前 65536B 一致），另一个文件 `other.bin` 未被采集；`fullpid=<tail pid>` + `fdpath=1` 时仅该进程的 3 字节追加被捕获（`readfull=3 ffds=1 fdpath=10/0`），换成 `fullpid=999999` 后 `readfull=0/0 ffds=0`；卸载 rc=0 `v7.0.5 exit seq=11 head=11 drops=0`，无重启。CI `52901796423` 双 job 绿。

- 7.0.4（2026-12-31，**Phase 3c 数据面/向量 IO 补齐**）：新增 11 个 syscall 钩子与事件类型 56–66：`sendmsg`(211)、`recvfrom`(207)、`recvmsg`(212)、`readv`(65)、`preadv`(69)、`preadv2`(286)、`sendfile`(71)、`splice`(76)、`copy_file_range`(285)、`getsockname`(204)、`getpeername`(205)。纯参数 u64 槽位载荷（不读用户 buffer），归 `BW_STAGE_EXTRA`，`kpmmon_show.py` 补齐 11 个解码器与 `tests/test_v702.py` 用例。修一个真 bug：arm64 `sys_call_table[71]` 指向 `__arm64_sys_sendfile64`，通用 `__arm64_sys_sendfile` 不在表里，钩错包装永不触发——`resolve_sys` 对 `sys_sendfile` 优先解析 `__arm64_sys_sendfile64`。真机（`192.168.252.247:5555`，`panic_on_oops=1`，NDK 编译的静态探针以 uid 10167 直接调 11 个 syscall）：`resolve summary found=51 miss=0 installed=51 arm64sys=53`，11 种事件各命中 1 条且参数解码正确（`SENDFILE out_fd=4 in_fd=3 count=4096`、`PREADV2 off=8192`、`COPY_FILE_RANGE fd_in=3 fd_out=4 len=4096`、`SPLICE`、`RECVFROM flags=0x40` 等）；卸载 rc=0 `v7.0.4 exit seq=90 head=90 drops=0`，`panic_on_oops=1`，无重启。CI `52896270931` 双 job 绿。

- 7.0.3（2026-12-31，**Phase 3b 全量内容流**）：新增事件 55 `READ_FULL`，`ctl0 full=1` 开启后 `on_read_after` 对 proc 白名单或 `path_interesting` 路径的 read 做**全量分块捕获**（每 read 最多 64KB，256B 批量 nofault 读用户 buffer，切 64B/块；每 fd 上限 256KB，全局 200k 块硬顶，不读全量用户 buffer 的旧限制被推翻）；载荷 `fd(4)|len(4)|off(u64)@8|chunk(4)@16|stream(4)@20|data[64]@24`。同一 fd 复用换文件时 `full_acc` 按路径重置并递增 stream id，宿主 `--read` 按 `(pid,fd,stream)` 分组按 off 排序重组，`KPMMON_READ_OUT=dir` 可导出原始字节。顺带修 3 个真 bug：① `ring.c` 二进制载荷被钳到 87B（`BW_PAYLOAD-1`）导致每 64B 块末字节丢，改回 88B；② `full=1` 下 `fd_skip_read` 对非 proc 白名单路径直接快返，加 `interesting` 标志绕过；③ 捕获锁内做 nofault 读改为锁内预留、锁外批量读。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：192,000B 测试文件经 dd 读入后重组 3000 块/192000B，sha256 与原文件完全一致（`a58d8f67…`）；`/proc/self/status` 重组 964B 可读；`seq=1651 drops=0`，卸载 rc=0，无重启。CI `52894453191` 双 job 绿，`tests/test_v702.py` 4/4。

- 7.0.2（2026-12-31，**Phase 2 加面 + Phase 3a fd 反查**）：新增 10 个反调试相关 syscall 钩子（`mprotect` 226 / `mmap` 222 / `ioctl` 29 / `fcntl` 25 / `bind` 200 / `getsockopt` 209 / `accept4` 242 / `rt_sigprocmask` 135 / `wait4` 260 / `process_vm_readv` 270），事件类型 45–54，纯参数 u64 载荷（不读用户 buffer），归 `BW_STAGE_EXTRA`（`stage=7` 全开、`stage=1` 可降级），`kpmmon_show.py` 增加对应解码（MPROTECT 标 RWX、MMAP 解 prot/flags/fd/off 等）。Phase 3a：`ctl0 fdpath=1` 显式开启后，`on_read` 对 fd 表未登记的 fd（模块加载前打开/私有 fd）调用内核 `fget` + `d_path`（`struct file.f_path` 偏移 16）反查真实路径，默认关闭；status diag 增加 `fdpath=hit/miss`。CI `52891080030` 双 job 绿；新增 `tests/test_v702.py` 3 用例。真机（`192.168.252.247:5555`，`panic_on_oops=1`）：`resolve summary found=40 miss=0 installed=40 arm64sys=42`、selftest OK；uid=10167 触发 `MMAP 978 / MPROTECT 647 / FCNTL 49 / SIGPROCMASK 37 / WAIT4 6` 等事件解码正确；`fdpath=1` 实测 `fdpath=298/0`，模块加载前打开的 fd（shell 继承 fd 3 的 dup fd 0）反查出 `/proc/20474/status`；连续读循环累计 `seq=79864 head=79864 drops=0`，卸载 rc=0 `seq=79864 drops=0`，无重启。

- 7.0.1（2026-12-31，**修死机重启 + 大容量连续 ring**）：v7.0.0 尝试的「弹性 chunk 池 + KPM 内核线程 drain 落盘」在本机 KP/KernelSU 4.19 上实测导致 6 次硬重启：① kthread `kernel_write` 受 SELinux `-EACCES`（`u:r:kernel:s0` 无 `/data/local/tmp` 写权限）；② 盲扫 `task_struct` 16KB 找 cred 触发 `Oops 96000005`（改用 KP `task_struct_offset.cred_offset=1904` + pin `cred->usage`）；③ 去除 chunk 池与 cred 后，单独 `ctl0 stream=1` 拉起 kthread 仍直接硬复位，无 Oops 输出——**KPM 内起内核线程是该 KP 构建的不稳定源**。按 KernelTrace `ring_try_push_irqoff`（无锁、无分配、满则 -ENOSPC）与 stackplz `perf_mmap`（消费端在用户态）的实例，v7.0.1 移除全部 kthread/cred/file-write 代码，改为 65536 槽/CPU 连续大环（8T 8CPU 68MB vzalloc）、hook 零锁零自旋、用户态 `kpmmon.py dump --su` 消费。CI `52887331040` 双 job 绿；真机 `panic_on_oops=1` 下 3 轮 4 核洪泛 + all-apps 累计 1,000,000 事件 `drops=0`、无重启，dump 268 事件 `--profile`/`--btf` 通过，卸载 rc=0 `seq=309 head=309 drops=0`。取舍：超过 65536 槽/CPU 物理窗口仍 drop-new 并计数；`ctl0 stream=` 保留为 no-op 兼容。

- 6.0.16-host（2026-12-30，**Phase B：吸收 stackplz/KernelTrace 宿主侧优点 + 接入 Mystic-Kernel-BTF**）：
  内核 .kpm 不变（v6.0.16 81/81 PASS 产物继续有效），仅增强宿主解码器：`tools/btf.py`
  从 `scllqk/Mystic-Kernel-BTF` detached 产物解析 bpftool `vmlinux.h` 结构体偏移与 raw BTF
  枚举常量，带 `kernelrelease.txt` vs `uname -r` 1:1 门禁；`tools/kpmmon_show.py` 新增
  `--btf/--uname`（CONNECT/SOCKET 类型化解码）与 `--profile`（进程/线程归并、syscall 直方图、
  高频路径、反调试链、BTF socket 分布）；`tests/test_btf.py` 4/4 通过，CI 增宿主工具自测步骤，
  release 附带 `tools/btf.py`。

- 6.0.16（2026-12-30，**Phase A：消除 bionic prctl 噪声 + 高水位优先准入**）：
  ① `on_prctl` 加 option 白名单，丢 `PR_SET_VMA(0x53564d41)`（bionic ~150 次/进程启动），
  只保留 dumpable/name/seccomp/no_new_privs/ptracer/pdeathsig/mm/tagged_addr 等反调试项；
  新增 `prctl_skip` 计数，实测全量 dump 253 条 PRCTL 中 `PR_SET_VMA=0`、clear 后累计
  `prctl_skip=3811`。② per-CPU ring 1024→2048（8T 8 CPU 约 2.2MB），高水位 3/4→9/10，
  并把 `SOCKET/CONNECT/SENDTO/EXECVE/PTRACE/SIGACTION/SIGALTSTACK/PRCTL/PERSON/KCMP/
  MINCORE/PIDFD_SIGNAL` 提升为高水位优先类；满槽仍 drop-new 防卡死。实测洪泛
  `drops=505012=fusedrop`，并发洪泛下 SOCKET/SENDTO 仍存活（T12C）。③ 尝试用 KP 导出的
  `sys_call_table` 做 `ni_syscall` 精确标注，但实测 `sct[437]` 非普通函数指针（KP 接管后
  表项语义不同），已回退该探测，保留准确日志 `skip optional sys_openat2 (absent in this kernel)`；
  `kcmp` 因 `CONFIG_CHECKPOINT_RESTORE=n` 返回 ENOSYS（KCMP 事件可触发），属内核能力缺失。
  CI `52752152641` 双 job 绿；8T 全量 **81/81 PASS** + 5 轮 4 核 pin 洪泛 0 倒序。

- 6.0.15（2026-12-30，**修多核并发下 drain seq 倒序**）：`bw_reserve_seq` 在本核 IRQ 关闭的
  极小临界区内同时取全局 seq 和预留 per-CPU 槽，保证同核槽序 == seq 序；配合 6.0.14 的
  uncommitted 槽有界等待。之前同核两写者可交错成「槽0=seq5、槽1=seq4」，drain 输出 5,4。
  5 轮 4 核 `taskset` pin 洪泛（每轮 1024 事件 + ~3000 drops）inversions=0。CI `52745173991`。

- 6.0.14（2026-12-30）：drain 遇到未提交槽不再跳过（会越过更旧 seq 先吐新 seq），改为有界
  yield 等提交、仍未提交则本轮停止，保持严格 seq 顺序。CI `52744545945`；真机 79/79 PASS。

- 6.0.13（2026-12-30，**修 personality 事件永不触发**）：arm64 4.19 `sys_call_table[92]` 指向
  `__arm64_sys_arm64_personality`（`arch/arm64/kernel/sys.c:60` 宏别名），通用
  `__arm64_sys_personality` 不在表里；`resolve_sys` 在 regs_mode 下优先解析真实入口。
  syscall_probe 实测 PERSON 事件出现。CI `52743978663`。

- 6.0.12（2026-12-30，**修 prctl/personality/kcmp 事件被全系统噪声吞掉**）：三类新事件共用
  256 cap 原挂在 `on_prctl/on_personality/on_kcmp` 回调入口（uid/filter 之前）；bionic 每个
  进程 ~150 次 `PR_SET_VMA` prctl 会瞬间烧空配额，目标进程的 PRCTL/PERSONALITY/KCMP 全部
  静默丢失。改为在 `bw_evt_put` 的 uid + filter 之后统一计数（与 CALLER/STACK/PATH_RET 一致）。
  同时修 kpmmon.py `status_text` 在 >200 条 KPMMON 行后取不到版本串导致 `--meta` 记
  `kpm=unknown`（附加抓 `kpm-monitor v*` init 行）。CI `52742077330`。

- 6.0.11（2026-12-30，**修 drops 计数恒 0**）：`bw_account_drop` 只加 `fusedrop/drop_cls/prio_drop`，
  漏了 per-CPU `h->drops`，导致 status `drops=` 与 drain `drops_out` 恒 0；补 `g_hdr[cur_cpu].drops++`。
  真机洪泛 1024 槽 + 642838 drops，`drops == fusedrop`。CI `52739002790`。

- 6.0.5–6.0.10（2026-12-30，**死机根因排查与修复**）：6.0.9 修加载死机真根因
  `bpf_copy_from_user(dst, size, src)` 参数顺序（此前按 `(dst, src, len)` 传入用户指针当 size，
  `usercopy_abort` BUG → `panic_on_oops=1` 直接 panic）；6.0.10 修卸载死机真根因
  `bbw_uninstall` 在 `bw_ring_shutdown()` 释放/置空 `g_hdr` 后仍打印 `bw_ring_head_total/drops_total`
  → NULL 解引用 Oops，并加 `active_put`/`ring_off` seq_cst 配对防 shutdown 竞态。
  详细数据见后续条目。

- 6.0.10（2026-12-30，**修卸载 NULL 解引用 + 竞态加固**）：`bbw_uninstall` 先快照
  `seq/head/drops` 再 `bw_ring_shutdown()`；`bw_ring_head_total/drops_total` 加空指针守卫；
  `bw_evt_put`/`bw_ring_drain` 改为先 `active_*++`(SEQ_CST) 再查 `ring_off/g_hdr/g_slots`，
  shutdown 用 SEQ_CST+fence 等归零后再 vfree。CI `52735912068` 绿；真机 load/unload×3 rc=0，
  `exit seq=1034 head=1034 drops=0`，dmesg 无新 Oops（panic_on_oops 测试时临时 0，测完恢复 1）。

- 6.0.9（2026-12-30，**修加载死机真根因**）：`bpf_copy_from_user` 真实签名是
  `(dst, u32 size, const void __user *src)`，此前按 `(dst, src, len)` 调用 → 用户指针被当
  size，`__check_object_size` 报 `Kernel memory overwrite attempt detected to process stack` /
  `kernel BUG at mm/usercopy.c:103`（`sys_connect` 钩子一生效即触发，全系统 connect 都会中）。
  修法：统一 `user_read_impl(dst, src, len)` 封装，bpf 后端按正确顺序调用；
  `copy_from_kernel_nofault` 顺序对但读用户地址恒 -EFAULT（STACK 全 0）。CI `52726621270` 绿；
  真机 load 成功；`panic_on_oops=0` 下实测 STACK count=6~7 帧、CONNECT sockaddr 正常。

- 6.0.5–6.0.8（2026-12-30，中间排查版，均因上述 usercopy BUG 在加载后死机）：6.0.5 引入
  `bpf_copy_from_user` 用户读；6.0.6 单 hook `el0_svc_common`；6.0.7 全量 `hook_syscalln`(fp)；
  6.0.8 改回逐 syscall inline `hook_wrap`。排查方法：`echo 0 > /proc/sys/kernel/panic_on_oops`
  后拿完整 dmesg Oops 栈（panic_on_oops=1 时 panic() 会 smp_send_stop，adb 抓 /proc/kmsg 尾部丢失）。

> **当前版本 v6.0.4（2026-12-30，分支 `perf-percpu-ring`）**：CI 全绿；
> v6.0.1 已通过 8T/Mystic 4.19 真机实测并卸载复原。v6.0.2 大 ring 在 8T 触发 panic 已回退。
> 未配置任何开机自启。v5.7.1 为上一稳定版（回退包见备份目录）。

- 6.0.4（2026-12-30，**回退大 ring，稳定性优先**）：回退 v6.0.2 的 8192 槽/CPU
  （8×8192×136B≈8.9MB vzalloc）到实测稳定的 1024 槽/CPU（≈1.1MB）。
  **真机事故**：v6.0.2 加载并在 `kpm unload` 时 8T 连续两次内核 panic；KP 记录的
  `panic addr`（`ffffff97668c1b30` / `ffffffafee0c1b30`）均精确对应 `panic()` 符号，
  pstore 无 console 记录，时间点吻合大 ring `vfree` 卸载路径；v6.0.1（1MB）此前反复加载/卸载稳定。
  保留 v6.0.2 的两项安全修复（optional `openat2` 跳过、FP 空时 512B 有界 SP 扫描兜底与
  解码器 `mode=fp|sp-scan`）与 v6.0.3 的跨 VA 桶过滤放宽。CI `52694892551` 绿、工具自测 59/59；
  **6.0.4 尚未上机验证**（设备刚从 panic 恢复，未配置开机自启）。

- 6.0.2/6.0.3（2026-12-30，**已撤回大 ring 改动**）：8192 槽/CPU + optional openat2 +
  SP-scan 栈兜底；6.0.2 在 8T `unload` 触发 panic，禁止采用。

- 6.0.1（2026-12-30，**8T/Mystic 4.19 真机实测修复**）：① R8 把 CALLER/STACK/PATH_RET
  cap 从 watch.c 迁到 ring.c 的 `uid + 动态过滤之后`，修非目标进程在布防前把 cap 烧空、
  目标拿不到调用链；② R9 `freeze_on_kill` 只对致命信号（9/6/11/15/5/8）或布防 uid 的
  exit 冻结，修系统 sig=32 实时信号导致永久冻结；③ `fusedrop` 只计真实丢弃，不再把静默期
  每次回调都算成 drop；④ 工具 `--su` 适配非 root adb shell（uid 2000）、`--cntfrq` 周期量级判定、
  `meta.json` 取 dmesg 中最新版本号、`grep -F '[KPMMON]'`。
  **真机证据**：`ring vzalloc cpus=8 per_cpu=1024 dynamic=1`, `cntfrq=19200000`, 30/31 hook
  （`sys_openat2` 在该内核 kallsyms 缺失）；`selftest`/`stage=3`/`path=` 白名单/`mark=`/`peek`/
  `uid 0 drain vs uid 2000 禁 drain`/`freeze_on_kill` 锁住 `FACCESS→PATH_RET→CALLER→STACK→KILL(9)`
  窗口/8 核满载 6s（8294 drop-new、`fuse_tripped=0`、1026 条 seq 严格递增且 128B 对齐）/
  卸载释放全部通过，uptime 连续无重启。已知限制：目标 app FP 链常空（用户态省略帧指针）。

- 6.0.0（2026-12-30，**稳定性底座 + 对抗取证功能升级**）：① **架构**（参考 ftrace producer-consumer、
  BPF ringbuf、KernelTrace `ring.c`/`kapi.c`、stackplz 前置过滤、Perfetto 有界批次）：删除全局
  `bw_lock`，改为 per-CPU 原子预留 + `committed` 两段发布，总预算固定 8192 条按 `nr_cpu_ids`
  动态 `vzalloc`（失败减半，4.4 静态兜底）；满载 **drop-new**（写者不推进 tail，消除可抢占同核写者
  覆盖在途槽的串写），高水位优先准入保护信号/退出/调用链；fd/rs 表改 32 条 striped 锁，
  `nofault_read` 移出锁内；fd 表 1024→4096 + 淘汰计数；getdents 单次 ≤64KB/128 项。
  ② **控制面**：零锁动态 `pid=/comm=/path=/sig=/sig_from=/sig_to=`、`stage=1|2|3`、
  `freeze_on_kill=1`（判死瞬间停记）、`mark=`、`selftest`；`.kpmmondump` 仅 uid 0 消费，
  新增 `.kpmmonpeek` 只读快照（uid 0/1000/2000），drain 批次 ≤4096 条；`ch_fds` 加 `generation`；
  卸载/清空的 active_put/active_drain/reset_busy 协议与动态 ring 释放。
  ③ **功能**：`ts` 改 `cntvct_el0` + 暴露 `cntfrq`；4.19 `__arm64_sys_*` 按 1 参 hook；
  新增 `BW_STACK`(41，≤7 帧 FP 链)、`BW_CLONE_RET`(42)、`BW_MINCORE`(43)、
  `BW_PIDFD_SIGNAL`(44)、`openat2`/`mincore`/`pidfd_send_signal` hook；CALLER 扩至全部
  interesting 路径；PATH_RET 补失败 openat；工具增多文件 seq 合并、`--maps`/`--handoff`/
  `--summary-diff`/`--report`/指纹 JSON/宿主机 `tools/kpmmon.py` 薄 CLI。
  ④ **验证**：GitHub Actions CI 全绿（U 符号白名单 + `version=6.0.0`/`v6.0.0-init ts=cntvct`/
  `v6.0.0-selftest` 双向断言），本机解码器合成夹具自测 59/59；真机双边验收待设备在线。

> **v5.6.0–v5.6.3 已废弃并回滚（2026-11-26）**：这四版尝试"needle 过滤式稀疏采样"——想在 KPM 层读出壳读到的字节内容。真机结论：(1) 恒丰逐字节读、单次 ret=1，采样累加凑不满 64B，真实场景 `scans=0`，目标未达成；(2) v5.6.3 把 `strncpy_from_user_nofault` 放进 `bw_lock_a()` 自旋锁内调用，原子上下文触发软锁死，设备卡死重启。根因是"壳读到的字节有何意义"属观测层次天花板——needle 比较在 so/VMP 内部完成、不经 syscall，KPM 看不见；判决证据应走静态逆向，非内核采样。当前版本 **v5.7.1**（纯只读监视器，main 线含 BW_CALLER + 4.4 适配），仓库/release/设备一致。

- 5.7.1（2026-12-02，**4.4 内核适配回合 main**）：① `BW_CALLER` / `KILL_SITE` 在 4.4 改走 KP `_task_pt_reg(current)`（`sys_*` 直参无 pt_regs 槽），`x8==syscall nr` + pc/sp/pstate 校验；4.19 的 `regs_mode=1` 分支保持原语句（`fargs->arg0` + 原偏移）。② 4.4 的 `sys_kcmp` 是 8 字节 weak stub（紧邻 `copy_namespaces`，间距 0x8），`hook_wrap` 的 16B trampoline 会写穿导致首个 fork/clone oops；4.4 改挂 `hook_syscalln(272)`，4.19 仍 `hook_wrap`。③ 4.4 实测 `found=27 miss=1 installed=27`，BW_CALLER pc/lr→libc、KILL pc→libc/lr→sh/fp/sp→stack。
- 5.7.0（2026-11-30，**BW_CALLER**）：OPENAT/GETDENTS 在 `/proc/` 路径附用户态 pc/lr（payload `tag|pc|lr|path[64]`，只读），用于把路径访问定位到 so/libc 调用点；4.4 由 v5.7.1 补齐 pt_regs 取帧。
- 5.5.3（2026-11-27，**KILL_SITE pc 取证**）：信号类事件（KILL/TGKILL/TKILL/SIGQUEUE/TGSIGQUEUE）payload 从 12B 扩到 16B，附 `pc@12`——触发 kill 的用户态返回地址（arm64 `pt_regs.pc@0x100`），用于确认 so 内到底哪个 kill gate 是致死点。纯只读取 pt_regs，不动用户 buffer/锁/账本/节流。解码器 KILL 行显示 `pc=0x…`。配合 maps 换算可得 libexec 内偏移，指导 JS 精准打单个 gate（避免盲改 94 个打乱 VMP 派发）。

- 5.5.2（2026-11-26，**修正 ring 的 x 计数缩水**）：v5.5.0 的 sr_throttle 1/256 节流让被压制的短读不进 evt_put，ring 里 BW_READ 事件的 `x<N>（dedup 合并计数）只反映放行数、缩水约 256 倍，无法反映真实扫描强度。修复：dedup 落盘时，对"未登记路径短读"（BW_READ + rdlen∈[1,8] + path 空）用 sr_throttle[] 的真实累计次数替换显示的 n（clamp 到 u16，靠 sr_pid/sr_fd 归属校验防 hash 碰撞串号）。只改落盘显示值，不动 dedup/双账本/节流本身、零额外锁、不放宽节流。精确值仍见 status 的 `sr total/top_n`。

- 5.5.1（2026-11-25，**status 暴露未登记短读精确计数**）：v5.5.0 的 1/256 节流会让 ring 的 x 计数缩水（x 只统计放过 evt_put 的次数），无法反映真实扫描强度。增强：新增与节流表并行的 `sr_pid[]/sr_fd[]` 记录槽归属，`status` 命令时扫描 1024 槽输出 `sr active=N total=N top_pid=N top_fd=N top_n=N`——**真实短读次数，未压缩**（每次短读都原子 ++，无论是否放行）。O(1024) 扫描只在用户敲 status 时执行，热路径零开销；clear 同步复位归属表。这样既保留 1/256 防熔断余量，又能看清"哪个 pid 的哪个 fd 被逐字节扫了多少次"。不动核心节流、双账本、auto-silent。
- 5.5.0（2026-11-25，**修复未登记路径 fd 的短读洪水导致熔断 bug**）：根因——`fd_note_read` 找不到 fd_table 条目时返回 `reads=0/last_len=-1`，on_read 节流条件 `last_len != rdlen` 恒真 → 每次 read 都发 BW_READ，恒丰 Thread-19 逐字节扫 `fd=303 len=1`（未登记路径）把 raw 账本打到 400 万触发 `fuse_trip` 回静默、ring 被 4010 条 READ 淹没。修复：新增无锁原子节流表 `sr_throttle[]`，对"未登记路径(path 为空) 且 len≤8"的重复短读每 256 次才放行 1 条事件（首次必放行）。已登记 fd 的正常节流、type26 短读采样、双账本、auto-silent 全部不动；clear 时清零节流表。真机复测确认 raw 不再打顶、不再误熔断。**这是防卡死体系的一块补丁，不是新能力。**
- 5.4.0（2026-11-25，**替换 v5.3 的三个 hook：从"注入器行为"改为"壳检测自身状态"**）：删除 v5.3 的 `memfd_create`/`process_vm_readv`/`process_vm_writev`（真机证实结构性抓不到——这三者由 root frida-server(uid 0) 发起，而 uid 门控对 uid 0 非信号事件一律过滤，换任何 uid 都抓不到，属死路）。改为新增 `prctl`(37, option+arg2+arg3 — `PR_SET_DUMPABLE`/`PR_SET_SECCOMP`/`PR_SET_NAME` 是壳改自身状态逃避检测)、`personality`(38, `ADDR_NO_RANDOMIZE` 反 ASLR/反模拟器)、`kcmp`(39, `KCMP_VM`/`KCMP_FILE` 反注入/反多开查共享资源)——三者都是壳反向探测自己有没有被调试/注入的 syscall，正合监视器初衷。三者共用独立 cap 256，全走 evt_put（继承 fuse_ok+uid 门控+自动回静默），只读寄存器参数、零 nofault 读、不碰 fargs argX。全部对照 Mystic 4.19.325 内核源码核对 SYSCALL_DEFINE 定义 + 真机 kallsyms 符号可见性。解码器同步 37=PRCTL(option 符号化 + ANTI-DEBUG/SECCOMP 标注)/38=PERSON(ADDR_NO_RANDOMIZE 标注)/39=KCMP(type 符号化 + 跨进程共享标注)。**clock_gettime/gettimeofday 明确排除**（反 hook 时序检测虽用它，但极高频、是 watchdog 卡死红线）。版本标识全量同步（KPM_VERSION + init/exit 日志 + LIFECYCLE + CI smoke）。
- 5.3.0（2026-11-25，**已被 v5.4.0 替换**；新增的 3 个反注入 syscall hook 真机证实结构性抓不到）：新增 `memfd_create`(37, 文件名前24B+flags)、`process_vm_readv`(38, 目标pid+lvec/rvec指针+iovcnt)、`process_vm_writev`(39, 同38)——memfd 是 frida agent 落 fd 的入口，process_vm 是跨进程读写的全貌。三者**共享独立 cap 128**，全部走 `evt_put`（继承 v5.2.0 的 fuse_ok+uid 门控+自动回静默），只读寄存器参数、不读用户 buffer（memfd 文件名用 `bbw_copy_path` 三级兜底），**不碰 fargs arg0-5**（无 wxshadow 的 arg5 坑）。解码器同步加 37/38/39 解析 + 修 3 个 bug（type7 CLONE_PROC 误解码、type8 PTRACE 崩溃、少条目文件误判 64B 崩溃）。对照 Mystic 4.19.325 内核源码逐条核对 nargs/ABI/符号可见性。
- 5.2.0（2026-11-24，**根因修复：30 秒烧光预算**）：① 双账本熔断——账本A `commit`（落盘数）100 万，正常反检测窗口从 30s → 约 8 分钟；账本B `raw`（原始准入，dedup 命中也算）400 万硬顶，专防「纯 dedup 洪水」（实测 raw20万 vs 落盘6.2万=3.2:1，旧账本把可免费压缩的重复也算预算，30s 烧光）；任一超限即回静默，ring 不清空。移除速率门（需阈值标定、有误触发丢注入现场的风险）。② 信号/退出/CLONE_THREAD 入口限流 256/256/512——这类事件绕过 uid 门控是洪水大头，前 N 条完整保留「谁杀了目标」证据，超额脉冲在入口就丢弃（不拿锁、不算 hash）。③ read 保持 v4.9.3 窄表（撤销宽表，避免 `/proc`、`/sys` 等宽前缀把无关 fd 翻成慢路径制造锁洪水）。status 显示双账本 + 三个 cap 计数。
- 5.1.0（2026-11-24，**新增低频事件 + 解码增强**）：新增 4 个低频 syscall hook——
  `rt_sigaction`(32, 自杀/崩溃 handler 安装)、`sigaltstack`(33, xcrash 备用栈特征)、
  `sched_getaffinity`(34, 反调试查 CPU 拓扑)、`pread64`(35, so/APK 完整性校验读)。
  pread 带独立参数 cap 512 + 内容采样 cap 256（`PREAD_SAMPLE` 36），不耗全局预算、不挤爆 ring。
  statx mask 塞进 PATH_RET 空闲字段（BTIME/CTIME 反篡改标注）。解码器解 socket family/type、
  connect IP:port（含 frida 端口 27042 标注）、PROC_READ needle、新类型 32-36。修 `%u` 打印瑕疵。
- 5.0.0（2026-11-24，**熔断 + 采集修复**）：① 自动熔断——单次布防（uid=NNNN）累计 20 万事件自动回静默，防 app 崩溃重启风暴/信号洪水把 seq 冲到百万级拖垮内核；CTL 新增 `off` 手动静默、status 显示 fuse 状态。② PROC_READ 大块 read 按 64B 分块采样（修真实 app 大块读 status/net/tcp 时 TracerPid 一直采不到的根因，旧逻辑只取前 64B）。③ PTRACE_RET 只记 TRACEME（滤掉 xcrash dumper 的 REGSET/PEEKTEXT 噪声）。④ `clear` 复位 type26 采样计数。⑤ 路径 hook（faccessat/statx/fstatat/readlinkat）新增 after 记录返回值（type 30 PATH_RET，能判断检测是否命中：`ret=-2` ENOENT=未命中）。⑥ 线程创建事件（type 31 CLONE_THREAD）。解码器同步 type 30/31 + PROC_READ needle 标注。
- 4.9.5（2026-11-24）：默认完全静默——未设 uid 一个事件都不记；`uid=0` 全 app、`uid=NNNN` 只监控目标。
- 4.9.0（2026-11-23）：内容级侦察——PROC_READ(27)/DIRENT(28)/PTRACE_RET(29)，read/getdents/ptrace after 采样真实内容。
- 4.8.2（2026-11-23）：独立短读采样表 `rs_table`（512 条）——v4.8.1 依赖 fd_table 建条目，实测 fdreg=11215 远超容量 1024、8 槽线性探测全满，私有 fd（fd=130，逐字节读 1132 次）建不成条目导致 type 26 零触发；本版按 (pid,fd) 独立累加，与路径登记解耦。
- 4.8.1（2026-11-23）：修 v4.8.0 漏采私有 fd——`fd_acc_sample` 现在为未登记路径的 fd 动态建采样条目（`create` 参数），真机验证抓到 `fd=126` 的 1092 次短读内容。
- 4.8.0（2026-11-23）：通用 READ 短读采样（type 26, `BW_READ_SAMPLE`）——对所有 `len<=8` 的 read 按 (pid,fd) 累加 64B 块（不依赖 fd 是否有路径，覆盖 pid 6980 读 `fd=126` 这类未登记路径的私有 fd）；独立于 MAPS_SAMPLE 的 2048 上限，本类 cap 512 条防挤爆 ring。解码器加 `read` mode 把采样块按 (pid,fd) 拼成可读串，还原被扫描的 needle/映射行。注：KILL_SITE（v4.7.0）已回退——它只能抓到 bionic abort 的 svc 通用路径，定位不到用户态判决点。
- 4.6.4（2026-11-23）：采样上限 640→2048 条（128KB）；640 条时样本在扫描早期就发完、被后续事件挤出 ring，dump 里一条都看不到。
- 4.6.3（2026-11-23）：maps 连续采样上限 64 条→640 条（4KB→40KB），覆盖 App 自身 so 所在的 maps 后半段。
- 4.6.2（2026-11-23）：`MAPS_SAMPLE` 改为连续 64B 块（原来每次只读 1 字节、24B 样本里只有首字节有效），每条带 maps 偏移，上限 64 条 = 4KB 原文。
- 4.6.1（2026-11-23）：新增 `MAPS_SAMPLE`（type 25）诊断事件——只对 `/proc/self/maps` 的 read 采样（前 64 次、每 512 字节一次），每条带 24B 缓冲 + fd + 读序号，用于定位保护 so 在 maps 中匹配的具体内容；限频不撑爆 ring。
- 4.6.0（2026-11-23）：改名 `kpm-monitor`，作者署名 ScllQk，中文简介；模块名/CTL 命令/魔法路径/日志前缀/产物名统一改为 `kpm-monitor`/`[KPMMON]`/`.kpmmondump`；解码器更名 `kpmmon_show.py`。
- 4.5.1（2026-11-23）：修 4.19 加载失败 `KP E unknown symbol: memset`——Makefile 加 `-ffreestanding -fno-builtin`；同时修 CI U 符号守卫的 awk 字段错误（原来 U 在 $1，`$2=="U"` 永远不匹配，守卫一直空跑）。
- 4.5.0（2026-11-23，**阶段1 监测器扩展**）：事件 64B→128B（data 88B）、ring 1024→4096；CTL0 `clear` 清 ring、`uid=NNNN` 目标门控；新增 close/exit/statx/connect/sendto/getdents64/read hook；fd→路径表（openat 登记，read/close 带出路径）。21 个 hook（statx 只在 4.19 存在，4.4 自动跳过）。
- 4.4.6（2026-11-23）：**4.19 参数 ABI 修正**——`__arm64_sys_*` 是 pt_regs 包装（1 参），真实 syscall 参数在 `regs->regs[0..5]`；此前按 `a->argN` 读到垃圾（文件名指针实测 0x38，strncpy 返回 -EFAULT）。所有 hook 改走 `sysarg()`：有 `sys_openat` 走直参，否则从 pt_regs 解包。
- 4.4.5（2026-11-23）：4.19 上内核 `strncpy_from_user` 在 hook 上下文同样读不到用户指针（21396/21394 全失败），加 `copy_from_kernel_nofault`/`probe_kernel_read` 逐字节兜底并打印失败指针。
- 4.4.4（2026-11-23）：修读取通道双内核根因——① `getuid/getpid` 必须用 `sys_` 全名解析；② 4.19 上 KP 的 `compat_strncpy_from_user` 实测 34235/34222 次失败，改用内核导出的 `strncpy_from_user`，失败才回退 KP helper。
- 4.4.3（2026-11-23，诊断版）：ctl0 status 增加 `openat/copyfail/pathhit/magic/fdreg/readhit` 计数器，定位读取通道 0 字节问题。
- 4.4.2（2026-11-23）：修 `resolve_sys()` 重复前缀 bug——回退时又拼一次 `__arm64_sys_`，生成不存在的 `__arm64_sys_sys_openat`。
- 4.4.1（2026-11-23）：comm 偏移扫描兼容 `"swapper/N"` 并校验第 8 字节；`__arch_copy_to_user` miss 时回退 `raw_copy_to_user`；init 日志增加 `found/miss/installed` 汇总。
- 4.4.0（2026-11-23）：`sys_*` ↔ `__arm64_sys_*` 自动回退；dedup 加 seq 校验 + 全临界区锁；路径过滤恢复子串语义；字符串 hash 按 NUL 终止；fd 哨兵改 -1；nargs 按真实签名。
- 4.3.0：二进制环形缓冲 + comm 标签 + 魔法路径读取通道（基线）。
