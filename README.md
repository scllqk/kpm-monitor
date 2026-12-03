# kpm-monitor

KernelPatch / APatch 内核态 **App syscall 监视器（只读）**。记录目标 App 访问的路径、fd、网络连接、信号/退出、反调试类 syscall，并对 `/proc` 短读做内容采样；事件写入内核环形缓冲，用户态解码器还原成可读事件流，并支持从崩溃/退出点向前倒推。

## 能力

- **28 个 syscall hook**：`openat` / `readlinkat` / `faccessat` / `newfstatat` / `statx` / `read` / `pread64` / `getdents64` / `execve` / `clone` / `socket` / `connect` / `sendto` / `ptrace` / `kill` / `tgkill` / `tkill` / `rt_sigqueueinfo` / `rt_tgsigqueueinfo` / `rt_sigaction` / `sigaltstack` / `sched_getaffinity` / `prctl` / `personality` / `kcmp` / `exit` / `exit_group` / `close`
- **路径访问取证**：fd → 路径回溯；路径类 syscall 记录返回值（`PATH_RET`，例如 `ret=-2` ENOENT = 未命中）
- **调用点定位**：`BW_CALLER` 给 `/proc` 路径访问附用户态 `pc/lr`；`KILL_SITE` 给信号事件附 `pc`，可换算到 so/libc 偏移，定位具体 kill gate
- **内容采样**：`PROC_READ`（分块读 status/net/tcp 等）、`MAPS_SAMPLE`、`DIRENT`、`PREAD_SAMPLE`、`READ_SAMPLE`（短读拼串）
- **防洪水**：双账本熔断（落盘 100 万 / 原始准入 400 万）、信号入口限流、未登记短读 1/256 节流、自动回静默
- **uid 门控**：未设 uid 时完全静默；`uid=NNNN` 只记目标进程，信号/退出类豁免

## 边界

只观测 **syscall 层**，不拦截、不改参数、不伪造返回值。它能回答“扫了哪些路径、读了什么、谁发的信号、调用点在哪”，回答不了“so/VMP 内部哪条指令做的判决”——needle 比较与分支判定在用户态完成，不经过 syscall。判决逻辑需要静态逆向配合。

## 工作方式

```
目标 App syscall
  → KPM hook（只读记录，128B/条）
  → 内核 ring（4096 条）
  → 魔法路径 /data/local/tmp/.kpmmondump 读出 events.bin
  → tools/kpmmon_show.py 解码
  → 可读事件流 / trace 倒推 / 内容还原
```

内核侧只负责“记”：热路径不做字符串拼装、不做语义还原；fd→路径、needle 标注、`×N` 去重展开、trace 倒推都在用户态解码器完成。

## 支持内核

| 内核 | 状态 | 说明 |
| --- | --- | --- |
| 4.19 | 完整支持 | Mystic 4.19.325（OnePlus 8T）实测基线 |
| 4.4 | 支持 | 4.4.302（Xiaomi MI 6）实测：`found=27 miss=1 installed=27`；无 `statx`（4.11 才引入），`sys_kcmp` 走 `hook_syscalln(272)` |

4.4 与 4.19 的 `sys_*` / `__arm64_sys_*` 符号差异、pt_regs 取参、`BW_CALLER` / `KILL_SITE` 的帧来源均由 `resolve_sys()` / `sysarg()` 自动处理。

## 构建

正式路径是 GitHub Actions：推 `main` 或 `v*` tag 自动构建，也可手动触发。产物 `kpm-monitor.kpm`。

```bash
gh workflow run build-kpm.yml
```

Release 同时提供 `kpm-monitor.kpm` 与 `tools/kpmmon_show.py`，两者按同一版本配套使用。

本地兜底（需自备 `aarch64-none-elf` 交叉链）：

```bash
make TARGET_COMPILE=aarch64-none-elf- KP_DIR=./KernelPatch
```

## 加载

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch
$K kpm load /data/local/tmp/kpm-monitor.kpm
$K kpm list
```

重启后需重新加载（或配置开机自启）。卸载：

```bash
$K kpm unload kpm-monitor
```

## 采集

```bash
K=/data/adb/modules/KPatch-Next/bin/kpatch

$K kpm ctl0 kpm-monitor clear          # 清空 ring 与计数
$K kpm ctl0 kpm-monitor uid=10196      # 只监控目标 uid
$K kpm ctl0 kpm-monitor status         # seq / drops / target / 双账本 / 采样计数
$K kpm ctl0 kpm-monitor off            # 手动静默
```

导出：

```bash
adb shell 'touch /data/local/tmp/.kpmmondump; cat /data/local/tmp/.kpmmondump > /sdcard/Download/events.bin'
adb pull /sdcard/Download/events.bin .
```

魔法路径只认绝对路径 `/data/local/tmp/.kpmmondump`，且仅 uid `0/1000/2000` 可读出。

## 解码

```bash
python3 tools/kpmmon_show.py events.bin all            # 全部事件
python3 tools/kpmmon_show.py events.bin sig            # 信号/退出（默认）
python3 tools/kpmmon_show.py events.bin path           # 路径/fd/网络
python3 tools/kpmmon_show.py events.bin proc           # PROC_READ / DIRENT / PTRACE_RET
python3 tools/kpmmon_show.py events.bin read           # 短读采样拼串
python3 tools/kpmmon_show.py events.bin trace          # 崩溃/退出前 30 个节点
python3 tools/kpmmon_show.py events.bin trace 10196 30 CLOSE
```

`trace` 的目标可以是事件类型名、路径/comm 子串或 `seq=N`；输出会标出同 pid 的上下文节点。解码器自动识别 64B / 128B 事件格式。

## 事件

每条事件 128B（小端）：

```
u64 ts | u32 uid | u32 pid | u32 seq | u16 type | u16 n | char comm[16] | u8 data[88]
```

| 类型 | 内容 |
| --- | --- |
| 1–17 | 路径、生命周期、socket、clone、close、exit |
| 18–25 | connect / sendto / getdents / read / statx |
| 26–29 | 短读采样、PROC_READ、DIRENT、PTRACE_RET |
| 30–36 | PATH_RET、CLONE_THREAD、SIGACTION、SIGALTSTACK、SCHEDAFF、PREAD、PREAD_SAMPLE |
| 37–39 | PRCTL、PERSONALITY、KCMP |
| 40 | CALLER（pc/lr） |

完全相同的连续事件合并为 `×N`；ring 满时丢最旧条目并累加 `drops`。

## 已知限制

- fd→路径表只覆盖模块加载之后 `openat` 打开的 fd，加载前已打开的老 fd 路径为空。
- 内容采样有独立上限（MAPS/PROC 512 块、PREAD 256 块），用于防止挤爆 ring。
- 信号类事件绕过 uid 门控，但有入口限流；极端洪水下信号证据可能被截断。
- 用户态 so 内部的判决逻辑不可见，需配合静态分析。

## 版本

当前 **v5.7.1**（2026-12-02）：4.4 内核适配回合 main，`BW_CALLER` / `KILL_SITE` 在 4.4 走 `_task_pt_reg`，4.19 保持原路径。

完整版本历史见 [CHANGELOG.md](CHANGELOG.md)。

## 目录

```
src/main.c              KPM 入口（KPM_INIT / KPM_CTL0 / KPM_EXIT）
src/watch.c             hook、环形缓冲、fd→路径表、读取通道
src/include/watch.h     对外接口
tools/kpmmon_show.py    事件解码器
KernelPatch/            编译所需头文件快照（不要修改）
.github/workflows/      build-kpm.yml
```
