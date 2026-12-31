# kpm-monitor v6.0.16

KernelPatch / APatch 内核态 **App syscall 只读监视器**，面向壳反调试对抗取证。
记录目标 App 的路径/fd/网络/信号/退出/反调试类 syscall 与用户态调用链，事件经
**per-CPU 无锁环形缓冲**由魔法路径导出，用户态解码器还原事件流、检测链与抹前/抹后差分。

## 能力（v6.0.16）

- **70 条 syscall hook 可解析**（真机 `found=70 miss=0 installed=70`，含 18 个 32 位 compat 包装；已删除本内核无符号的 `openat2`/`kcmp` 钩子与事件类型），默认全静默；
  4.19 `__arm64_sys_*(const struct pt_regs *)` 按真实 1 参签名挂钩，4.4 `sys_*` 直参；
- **per-CPU 无锁 ring**：总预算固定 8192 条（按 `nr_cpu_ids` 动态 `vzalloc`，无 vzalloc 时静态兜底）；
  原子预留 + 每槽 `committed` 两段发布；满载 **drop-new**（写者永不推进 tail），无全局自旋锁；
- **检测面取证**：`PATH_RET`（含失败 `openat` 的 ENOENT/EACCES）、fd→路径表 4096 槽带淘汰与压力计数、
  `PROC_READ`/`MAPS_SAMPLE`/`DIRENT`/`READ_SAMPLE`/`PREAD_SAMPLE` 有界内容采样、getdents 单次 ≤64KB/128 项；
- **调用链定位**：`BW_CALLER`（pc/lr，扩至全部 interesting 路径）、`BW_STACK`（有界 FP 链 ≤7 帧）、
  `KILL_SITE` 信号寄存器；时间戳为 `cntvct_el0` 周期 + `cntfrq` 暴露，解码器换算 ns；
- **进程/线程树与代际**：`BW_CLONE_RET`（子/父 pid + flags）、`BW_LIFECYCLE` 标记与代际锚；
- **防洪水与保现场**：双账本（commit 100 万 / raw 400 万）、per-CPU dedup、信号/退出/clone cap（过滤后计数）、
  未登记短读 1/256 节流、高水位优先准入（信号/退出/CALLER/STACK/PATH_RET/路径探测优先）、
  `freeze_on_kill=1` 判死瞬间原子停记保住 KILL 前窗口、按类别 `drop_cls` 计数；
- **零锁动态入口过滤**：`pid=` / `comm=` / `path=` / `sig=` / `sig_from=` / `sig_to=`、
  `stage=1|2|3`（不卸载解钩即可按组降级）、`mark=` 窗口标记、`selftest` ABI 自检。

## 边界

只观测 **syscall 层**，不拦截、不改参数、不伪造返回值。能回答「扫了哪些路径与内容、命中/未命中、
谁发的信号、so 内调用链坐标」，回答不了「so/VMP 内部哪条指令做的 needle 比较与判决」——
那是用户态 inline hook（stackplz）或脱壳后指令级追踪（KernelTrace）的层。
32 位 compat 进程默认不在捕获面内（预留 `stage=4`）。

## 工作方式

```
目标 App syscall → KPM hook（零全局锁，128B/条）
  → per-CPU ring（8192 条，按 seq 有序归并）
  → /data/local/tmp/.kpmmondump（消费式，仅 uid 0）
    /data/local/tmp/.kpmmonpeek（只读快照，uid 0/1000/2000）
  → tools/kpmmon_show.py / tools/kpmmon.py 解码、差分、--handoff
  → stackplz --brk / KernelTrace --entry-va 接力定位判决
```

## 支持内核

| 内核 | 状态 | 说明 |
| --- | --- | --- |
| 4.19 | 完整支持 | Mystic 4.19.325（OnePlus 8T，`CONFIG_NR_CPUS=8`）实测基线 |
| 4.4 | 暂不维护 | 当前以 OnePlus 8T / 4.19.325 为准；4.4 分支（`fp_nr` + `hook_syscalln`）暂不维护 |

## 构建

GitHub Actions 自动构建（`push main` / `v*` tag / `workflow_dispatch`）：

```bash
gh workflow run build-kpm.yml
```

产物 `kpm-monitor.kpm` 与 `tools/*.py` 按同一版本配套发布。本地兜底：
`make TARGET_COMPILE=aarch64-none-elf- KP_DIR=./KernelPatch`

## 加载 / 卸载

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch
$K kpm load /data/local/tmp/kpm-monitor.kpm
$K kpm ctl0 kpm-monitor selftest     # 先验 ABI/符号/CPU 数/cntfrq
$K kpm unload kpm-monitor            # 逐项解钩 + 等排空 + 释放动态 ring
```

禁止开机自启；加载前核对版本串 `version=6.0.16`，v5.7.1 回退包见备份目录。

## 控制（ctl0，stdout 为 ok，诊断在 dmesg）

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch
$K kpm ctl0 kpm-monitor clear                # 清 ring / fuse / freeze / fd 表
$K kpm ctl0 kpm-monitor uid=10196            # 布防目标 uid
$K kpm ctl0 kpm-monitor pid=12345             # 按 tgid 过滤
$K kpm ctl0 kpm-monitor path=/proc/self/maps  # 路径白名单（最多 16 条，path=- 清）
$K kpm ctl0 kpm-monitor sig_from=0 sig_to=12345 sig=9   # SignalTracer 式信号三轴
$K kpm ctl0 kpm-monitor stage=7              # 1=core 2=proc 4=extra（不重挂 hook）
$K kpm ctl0 kpm-monitor freeze_on_kill=1     # 判死瞬间停记、锁住 KILL 前窗口
$K kpm ctl0 kpm-monitor mark=before_cloak    # 抹前/抹后窗口标记
$K kpm ctl0 kpm-monitor status               # cpus/per_cpu/cntfrq/stage/freeze/drop_cls/sr
$K kpm ctl0 kpm-monitor off                  # 回静默
```

## 导出与解码

```bash
adb shell 'touch /data/local/tmp/.kpmmondump; cat /data/local/tmp/.kpmmondump > /sdcard/Download/events.bin'
adb pull /sdcard/Download/events.bin .
python3 tools/kpmmon_show.py events.bin --summary --handoff --maps tombstone.txt
python3 tools/kpmmon_show.py before.bin after.bin --summary-diff --report
python3 tools/kpmmon.py arm --serial <SERIAL> --uid <UID>
python3 tools/kpmmon.py dump --serial <SERIAL> --meta
```

`--cntfrq` 将 `cntvct` 周期换算 ns，`--t0` 对齐墙钟；`--summary-diff` 验证抹前/抹后检测项与 KILL 是否消失；
`--handoff` 直接给出 `stackplz --brk '<so>+0x<off>'` / `ktrace trace --entry-va` 命令。

## 事件

128B 定长（小端）：`u64 ts(cntvct) | u32 uid | u32 pid | u32 seq | u16 type | u16 n | char comm[16] | char data[88]`

| 类型 | 内容 |
| --- | --- |
| 1–24 | 路径、生命周期、socket、clone、ptrace、kill 家族、exit、read/connect/getdents/statx 等 |
| 25–36 | MAPS_SAMPLE / READ_SAMPLE / PROC_READ / DIRENT / PTRACE_RET / PATH_RET / CLONE_THREAD / SIGACTION / SIGALTSTACK / SCHEDAFF / PREAD / PREAD_SAMPLE |
| 37–38 | PRCTL / PERSONALITY |
| 40 | CALLER（tag/pc/lr/path） |
| 41 | STACK（tag/pid/pc/lr + ≤7 帧 FP 链） |
| 42 | CLONE_RET（子 pid/父 pid/flags） |
| 43 | MINCORE（addr/len） |
| 44 | PIDFD_SIGNAL（pidfd/sig/flags） |

全局 `seq` 单调；完全相同的连续事件合并 `×N`；满载丢新并计入 `drops` / `prio_drop` / `drop_cls`。

## 已知限制

- fd→路径表覆盖模块加载后 `openat` 打开的 fd（4096 槽 + 淘汰）；模块加载前打开的 fd 可用 `ctl0 fdpath=1` 在 read 时 `fget+d_path` 反查；
- 内容捕获：`ctl0 full=1` 时对 proc 白名单/interesting 路径全量分块流（事件 55，默认每 fd 256KB 可用 `fullcap=` 调、每 read 64KB、全局 200k 块；`fullpath=`/`fullpid=` 过滤，独占模式不与旧采样重复）；未开时仅旧采样 cap（READ 512 / PREAD 256 块）；
- 普通文件 READ 事件默认不逐条上报（`fd_skip_read` 跳过非 proc 路径），需内容时开 `full=1`；
- 新增数据面钩子（56–66）只记参数不读内容，受 `stage=1` 降级与 uid 门控；
- 信号/退出类绕过 uid 门控但受 cap/优先准入约束；极端洪水仍可能截断；
- 32 位 compat：覆盖 18 个 AArch32 专用包装（open、openat、getdents、execve、execveat、fcntl/fcntl64、ioctl、getsockopt、readv、preadv、preadv2、process_vm_readv、process_vm_writev、ptrace、newfstatat、mmap2、aarch32_pread64）及共享 native 包装的 syscall，事件带 `[32b]` 标记，可用 `ctl0 compat=0` 关闭；
- so/VMP 内部判决逻辑不在当前捕获面内（需 stackplz/KernelTrace 接力）。

## 宿主侧 BTF 类型化解码与行为剖面（v6.0.16-host）

不改内核模块、不加设备端进程：`kpmmon_show.py` 新增

- `--btf <detached-btf-419 目录|.btf|vmlinux.h> [--uname $(uname -r)]`：用
  `scllqk/Mystic-Kernel-BTF` 的 bpftool 生成 `vmlinux.h` 计算结构体成员字节偏移
  （CONNECT 按 `sockaddr_in`/`sockaddr_in6`/`sockaddr_un` 偏移解出 family/port/IPv4/IPv6/UNIX path；
  SOCKET 用 raw BTF enum 解出 `SOCK_STREAM`/`IPPROTO_TCP` 并识别
  `SOCK_CLOEXEC|SOCK_NONBLOCK`），`kernelrelease.txt` 与 `uname -r` 不一致直接拒绝加载；
- `--profile`：KernelTrace 风格的离线行为剖面（syscall 直方图、按 uid/pid 归并的进程与线程、
  高频路径、每进程反调试事件链、BTF 类型化 socket 分布），支持多 dump 合并。

v6.0.16 真机 dump 实测：`AF_INET(BTF) 127.0.0.1:9`、`SOCK_STREAM|SOCK_CLOEXEC`、
`profile events=1508 uids=4 pids=7 comms=24`；`tools/test_kpmmon.py` 全通过，
`tests/test_btf.py` 4/4 通过（含真实 detached BTF enum 门禁用例）。

## 版本

当前 **v7.12.0**（2026-12-31）：65536 槽/CPU 连续大环（8T 8CPU ~68MB）、hook 零锁零自旋、用户态 dump；真机 `panic_on_oops=1` 下洪泛 1,000,000 事件 `drops=0` 无重启，卸载 rc=0。内核模块不再起 kthread（v7.0.0 的 chunk 池 + kthread 方案在本 KP 构建上实测硬重启，详见 CHANGELOG）。v7.0.2 加 10 个反调试 syscall 钩子（mprotect/mmap/ioctl/fcntl/bind/getsockopt/accept4/sigprocmask/wait4/process_vm_readv，40/40 钩子真机解析成功）与可选 `ctl0 fdpath=1`（fget+d_path 反查 fd 路径，真机 298 次命中、0 miss，能把模块加载前打开的 fd 解出真实路径）；79,864 事件 `drops=0`，无重启。v7.0.3 加 `ctl0 full=1` 全量内容流（事件 55 `READ_FULL`，每 fd 256KB、64B/块），192KB 文件重组 sha256 与原文件一致。v7.0.4 补 11 个数据面/向量 IO 钩子（sendmsg/recvfrom/recvmsg/readv/preadv/preadv2/sendfile/splice/copy_file_range/getsockname/getpeername，事件 56–66，共 51 钩子真机全解析），并修 `sys_sendfile` 需钩 `__arm64_sys_sendfile64` 的入口问题。v7.0.5 给 `full=1` 加 `fullpath=`/`fullpid=`/`fullcap=` 运行时过滤、改为独占内容模式（不再与旧采样重复发事件），`clear` 重置全量流状态。v7.0.6 补宿主 `--read` 路径关联/sha256/GAP/截断标记与 `--profile` 流统计、路径哈希流归属、`d_path` 结果缓存、`tools/device_regression.sh` 回归脚本与 `tools/bench_syscall.c` 开销基线（read8 189.9→262.0 ns/op）。v7.0.7 补 32 位 AArch32 compat 钩子（13 个，`ctl0 compat=0|1`，真机 64/64 钩子安装）、SP-scan 栈兜底强化（2KB、ARM32/Thumb 地址、compat pt_regs 取参）、`kpmmon.py` 自动 su 与 `watch` 持续拉取。v7.0.8 加 `FULL_META`(67) 流路径事件、满 cap 立即发截断标记、aarch32_pread64（offset 取 r4:r5）、status `fmeta/drop_cpu`，回归脚本覆盖 full cap。v7.0.9 加 32 位事件打标（type bit15，宿主 `[32b]`）、compat `open`/`getdents`、`ctl0 extra=0|1` 解钩/重挂 EXTRA 类钩子、`watch --filter` 与 seq 断档告警。v7.10.0 补向量读全量内容流（readv/preadv/preadv2 + compat）、FULL_META 完整路径与 gen 校验、execveat 与 process_vm_writev（事件 68）、extra 并发保护。v7.11.0 删除无符号 openat2/kcmp；栈回溯 STACK(41) 7 帧 + STACK_EXT(69) 续 10 帧、宿主机合并 17 帧、FP<7 即 SP-scan 合并、`--maps` 自动按可执行映射过滤帧；sendfile/splice/copy_file_range/mmap 发 CONTENT_RANGE(70)，宿主 `dump/watch` 自动 dd 抓取并按合成 FULL_META+READ_FULL 流附回（`--no-fetch` 可关）；环 75% 高水位只留 CORE/PROC；seq u32 回绕宿主检测。v6.0.16 历史验收：8T/Mystic 4.19 真机全功能测试 81/81 PASS（加载/卸载、事件覆盖、
过滤/stage、peek/dump、freeze、单核/多核洪泛 drop-new 与 seq 严格排序、真实 App STACK 7 帧、
解码器与 kpmmon.py）。修掉 v6.0.5–6.0.14 的加载 usercopy 参数序、卸载 NULL 解引用、
prctl cap 位置、drops 计数、personality 符号、drain seq 倒序问题；v6.0.16 过滤 bionic
PR_SET_VMA 噪声（2048 槽/CPU + 90% 高水位 + 关键事件优先准入）。v7.12.0：满环 drop-oldest + seqlock 覆盖最旧槽（不再 drop-new）、取消采样/信号终身硬上限与 fuse 熔断门（环 >=75% 只放 CORE/PROC 兜底）、跨 dump 文件 seq 回绕按 ts 对齐、内容抓取增加 `/proc/<pid>/fd/<fd>` 回退。
32 位 compat 已覆盖（18 个专用包装 + type bit15 打标）。
历史见 [CHANGELOG.md](CHANGELOG.md)。

## 目录

```
src/main.c              KPM 入口（KPM_INIT / KPM_CTL0 / KPM_EXIT）
src/watch.c             hook、fd/rs 表、ctl0、读取通道
src/ring.c              per-CPU 无锁 ring、dedup、双账本、cap、freeze
src/filter.c            零锁动态入口过滤
src/include/            watch.h / bw_ring.h / bw_filter.h
tools/                  kpmmon_show.py / btf.py / kpmmon.py / test_kpmmon.py / fixtures/
tests/syscall_probe.c   静态 aarch64 syscall 触发探针（覆盖 prctl/personality/ptrace/mincore/pidfd/sigqueue/tkill/tgkill/statx/sendto）
tests/test_btf.py      宿主侧 BTF 解析 / kernelrelease 门禁 / profile 单元测试
KernelPatch/            编译所需头文件快照（不要修改）
.github/workflows/      build-kpm.yml
```
