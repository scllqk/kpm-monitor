# kpm-monitor

KernelPatch / APatch 内核态 **App syscall 监视器（只读）**。通过 syscall hook 记录 App 访问的路径/文件、fd、网络连接、信号/退出事件，并对 `/proc/self/maps` 等短读做内容采样，写入内核环形缓冲，再由用户态经魔法路径读出。支持按 uid 门控、fd→路径回溯，以及对任意事件向前倒推 N 个节点（崩溃/异常前的"面包屑"）。

**边界**：只观测 syscall 层，不拦截、不改参数；用户态 so 内部的检测判决（比对特征后决定自杀）不可见——它能回答"扫了什么、谁发的信号"，回答不了"哪行 so 代码做的判决"。

## 取证闭环：内核只负责"记"，用户态负责"读得懂"

这是本项目最容易被误解的一点：**KPM 模块本身不产出可读证据，它只把 syscall 事件以定长二进制写进内核环形缓冲**。真正把 ring 变成"壳扫了哪些路径 / 谁发了 SIGKILL / 检测是否命中（PATH_RET ret=-2=未命中）"的，是用户态解码器 `tools/kpmmon_show.py`。两者是同一条证据链的两半，缺一半就不成立：

```
目标 App syscall → KPM hook（只读记录）→ 内核 ring[4096]（128B/条二进制）
→ 魔法路径 /data/local/tmp/.kpmmondump 读出 events.bin
→ kpmmon_show.py 解码 → 可读事件流 / trace 倒推（崩溃/退出前的"面包屑"）
```

为什么解码器放在用户态、不塞进内核：内核侧要的是**最小、只读、低延迟**（hook 热路径里不能做字符串拼装/格式化）；把语义还原（fd→路径回溯、needle 标注、`×N` 去重展开、trace 倒推）放到用户态，既不让内核变重，也让证据可以按 `all` / `trace` / `read` / `sig` 多视角反复重放。因此**用户态解码器是正式交付物，不是随手脚本**——v5.2.0 起它与 `.kpm` 一起放进 GitHub Release。

## 目录

- `src/main.c` — KPM 入口（`KPM_INIT` / `KPM_CTL0` / `KPM_EXIT`）
- `src/watch.c` — hook、环形缓冲、fd→路径表、读取通道
- `tools/kpmmon_show.py` — 事件解码器（自动识别 64B/128B，支持 trace 倒推）
- `KernelPatch/` — 编译所需头文件快照（1.4MB，**不要改**）
- `.github/workflows/build-kpm.yml` — GitHub Actions 构建

## 编译

正式路径 = GitHub Actions（本地不装交叉链）。推 `main` 或 `v*` tag 自动构建，也可 `workflow_dispatch` 手动触发。产物 `kpm-monitor.kpm` 作为 artifact 上传；tag 同时发 Release。**Release 含两个交付物**：`kpm-monitor.kpm`（内核模块）+ `kpmmon_show.py`（用户态解码器）——两者是一条证据链的两半，用解码器请从同一 release 下载配套版本，避免事件布局版本错配（64B/128B 靠解码器自动识别，但事件类型定义要对齐）。下载地址：`https://github.com/scllqk/kpm-monitor/releases`（当前 v5.7.1）。

本地兜底（需自备 aarch64-none-elf 交叉链）：

```bash
make TARGET_COMPILE=aarch64-none-elf- KP_DIR=./KernelPatch
```

## 加载

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch
$K kpm load /data/local/tmp/kpm-monitor.kpm
$K kpm list
```

重启后需重新加载（或确认开机自启）。卸载：`$K kpm unload kpm-monitor`。

## 采集与解码

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch
$K kpm ctl0 kpm-monitor clear            # 清空 ring
$K kpm ctl0 kpm-monitor uid=10196        # 只记目标 uid（信号/退出类豁免）
$K kpm ctl0 kpm-monitor status           # 看 seq/drops/target/diag
adb shell 'touch /data/local/tmp/.kpmmondump; cat /data/local/tmp/.kpmmondump > /sdcard/Download/events.bin'
adb pull /sdcard/Download/events.bin .
python3 tools/kpmmon_show.py events.bin all 10196
python3 tools/kpmmon_show.py events.bin trace        # 崩溃/退出前 30 个节点
python3 tools/kpmmon_show.py events.bin trace 10196 30 CLOSE
python3 tools/kpmmon_show.py events.bin read          # 采样块按(pid,fd)拼成可读串
```

内核侧只认绝对路径 `/data/local/tmp/.kpmmondump`，且仅 uid 0/1000/2000 可 drain。v4.5+ 每条事件定长 128B（小端，旧版 64B 由解码器自动识别）：

```
u64 ts(jiffies) | u32 uid | u32 pid | u32 seq | u16 type | u16 n
char comm[16] | char data[88]
```

ring 4096 条。完全相同的高频事件去重压成 `×N`；fd→路径表只记模块加载后 openat 打开的 fd，之前已打开的老 fd 路径为空。`trace` 模式可把任意事件（退出/信号/CLOSE/CONNECT/路径子串/`seq=N`）设为目标，打印它前面的 N 个节点。

`dmesg | grep '\[KPMMON\]'` 可看 hook 解析/安装状态、seq/head/drops/comm_off、`status`/`diag`。

## 跨内核符号兼容

4.4 内核导出 `sys_openat`，4.19+ 导出 `__arm64_sys_openat`，两者互斥。`resolve_sys()` 先查 `sys_*`，miss 再查 `__arm64_sys_*`；init 日志里的 `arm64sys=N` 是本次走回退的符号数。4.19 的 `__arm64_sys_*` 是 pt_regs 单参包装，所有取参统一走 `sysarg()`。`__arch_copy_to_user` / `jiffies` / `init_task` 两台机器都在。

## 4.4 内核验收基线（v5.7.1 实测，2026-12-02）

| 项 | 4.4.302-LK+（MI6, Android 15 userspace） |
|---|---|
| 内核 ABI | `sys_*` 直参，`regs=0 arm64sys=0`；KP 启动 `pt_regs offset: 140` |
| hook 汇总 | `found=27 miss=1 installed=27`；`sys_kcmp` 走 `hook_syscalln(272)`（fp 表项） |
| 唯一 miss | `sys_statx`——4.4 内核没有 statx（4.11 才引入），属预期 |
| 加载错误 | 无 `KP E` / `resolve fail` / `hook fail`；unload `rc=0` |
| dump | 1457–1736×128B，解码正常；`copyfail=0`，`magic=2 readhit=107` |
| 内容采样 | PROC_READ 解出 `TracerPid: 0` / `Uid: 2000`；MAPS_SAMPLE / DIRENT / PREAD_SAMPLE 均正常 |
| BW_CALLER | `openat("/proc/self/status")` 实测 pc/lr 非 0，maps 换算落在 libc r-xp |
| KILL_SITE | `kill -0` 实测 pc→`libc.so` r-xp(+0xbcd48)、lr→`/system/bin/sh` r-xp(+0x22e88)、fp/sp→`[stack]` |
| 稳定性 | 连续 read/openat/getdents/kill 探测 45s+，loadavg 平稳，无 Oops/soft lockup/RCU stall |

> v5.5.7 是未发布的中间构建：4.4 KILL_SITE 已拿到 pc/lr，但 `sys_kcmp` 仍是 8 字节 weak stub（紧邻 `copy_namespaces`，间距 0x8），`hook_wrap` 的 16B trampoline 写穿到 `copy_namespaces+0`，首个 fork/clone 即 oops。v5.5.8 在 release 线修复；v5.7.1 把同一修复回合到 main，并让 BW_CALLER 在 4.4 也可用。
>
> 4.19 的 `regs_mode=1` 分支保持原语句（`fargs->arg0` + 原偏移；kcmp 仍 `hook_wrap`），本次未重测，沿用 v5.5.5 基线。

## 版本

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
