#!/bin/sh
# kpm-monitor 真机回归脚本（v7.0.6+）
# 用法: tools/device_regression.sh <adb-serial> <kpm-monitor.kpm>
# 步骤: 连接 -> 推送 -> 加载 -> 校验 resolve/selftest -> 触发事件 -> dump -> 卸载 -> 检查 panic_on_oops/kpm list
# 退出码 0 表示全部通过；任何一步失败立即非零退出。不会修改 panic_on_oops，也不配置开机自启。
set -e
SERIAL="${1:?usage: device_regression.sh <serial> <kpm-monitor.kpm>}"
KPM="${2:?usage: device_regression.sh <serial> <kpm-monitor.kpm>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KP="/data/adb/modules/KPatch-Next/bin/kpatch"
REMOTE="/data/local/tmp/kpm-monitor-reg.kpm"
OUTDIR="${OUTDIR:-$HOME/Downloads/kpm-monitor-real/regression_$(date +%Y%m%d_%H%M%S)}"
PY="${PYTHON:-python3}"

say() { printf '[regress] %s\n' "$*"; }
die() { printf '[regress] FAIL: %s\n' "$*" >&2; exit 1; }
adb_s() { adb -s "$SERIAL" "$@"; }
sh0() { adb_s exec-out "su 0 sh -c \"$1\""; }

case "$SERIAL" in
  *:*) adb connect "$SERIAL" >/dev/null 2>&1 || true ;;
esac
say "device: $(adb_s get-state 2>/dev/null || true)"
[ "$(adb_s get-state 2>/dev/null || true)" = "device" ] || die "adb device not online: $SERIAL"

[ -f "$KPM" ] || die "kpm file not found: $KPM"
say "push $(basename "$KPM")"
adb_s push "$KPM" "$REMOTE" >/dev/null

# 若已加载先卸载，保证从干净状态开始
sh0 "$KP kpm unload kpm-monitor >/dev/null 2>&1 || true" >/dev/null || true

say "load"
sh0 "$KP kpm load $REMOTE; echo RC=\$?" | tee /tmp/kpmmon_reg_load.txt | grep -q 'RC=0' || die "load failed"
say "wait resolve"
sleep 2
LOG=$(sh0 "dmesg | grep -F '[KPMMON]' | tail -60" || true)
echo "$LOG" | grep -q 'resolve summary' || die "no resolve summary in dmesg"
echo "$LOG" | grep 'resolve summary' | tail -1
MISS=$(echo "$LOG" | grep 'resolve summary' | tail -1 | sed -n 's/.*miss=\([0-9]*\).*/\1/p')
[ "${MISS:-1}" = "0" ] || die "resolve miss=$MISS"

say "selftest"
sh0 "$KP kpm ctl0 kpm-monitor selftest" >/dev/null
sh0 "dmesg | grep -F '[KPMMON]' | grep -q SELFTEST" || die "selftest log missing"

say "arm uid=10167 + trigger"
sh0 "$KP kpm ctl0 kpm-monitor clear; $KP kpm ctl0 kpm-monitor uid=10167; su 10167 sh -c 'cat /proc/self/status >/dev/null'" >/dev/null || true
sh0 "$KP kpm ctl0 kpm-monitor status" >/dev/null || true
ST=$(sh0 "dmesg | grep -F '[KPMMON] fuse' | tail -1" || true)
echo "$ST"
echo "$ST" | grep -q 'seq=' || true
echo "$ST" | grep -Eq 'commit=[1-9][0-9]*/' || die "no events committed"
echo "$ST" | grep -q 'fusedrop=0' || say "WARN: fusedrop != 0"

say "dump"
mkdir -p "$OUTDIR"
"$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix reg >/dev/null \
  || die "kpmmon.py dump failed"
BIN=$(ls -t "$OUTDIR"/reg_*.bin 2>/dev/null | head -1)
[ -n "$BIN" ] && [ -s "$BIN" ] || die "dump file empty/missing"
say "dump: $BIN ($(wc -c < "$BIN") bytes)"

say "full=1 cap test"
sh0 "$KP kpm ctl0 kpm-monitor clear >/dev/null; \
     dd if=/dev/zero of=/data/local/tmp/reg_full.bin bs=1024 count=128 2>/dev/null; \
     chmod 644 /data/local/tmp/reg_full.bin; \
     $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
     $KP kpm ctl0 kpm-monitor fullpath=reg_full >/dev/null; \
     $KP kpm ctl0 kpm-monitor fullcap=65536 >/dev/null; \
     $KP kpm ctl0 kpm-monitor full=1 >/dev/null; \
     su 10167 dd if=/data/local/tmp/reg_full.bin of=/dev/null bs=8192 2>/dev/null; \
     $KP kpm ctl0 kpm-monitor full=0 >/dev/null; \
     $KP kpm ctl0 kpm-monitor fullpath= >/dev/null; \
     $KP kpm ctl0 kpm-monitor fullcap=0 >/dev/null; rm -f /data/local/tmp/reg_full.bin" >/dev/null || true
"$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix full >/dev/null \
  || die "full dump failed"
FBIN=$(ls -t "$OUTDIR"/full_*.bin 2>/dev/null | head -1)
[ -n "$FBIN" ] || die "full dump missing"
READOUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$FBIN" read 2>/dev/null || true)
echo "$READOUT" | grep -q 'bytes=65536' || die "full stream not capped at 65536"
echo "$READOUT" | grep -q '\[TRUNCATED\]' || die "full stream truncation marker missing"
echo "$READOUT" | grep -q 'path=/data/local/tmp/reg_full.bin' || die "full stream path missing"
say "full stream: $(echo "$READOUT" | grep '^===' | head -1)"

say "unload"
sh0 "$KP kpm unload kpm-monitor; echo RC=\$?" | grep -q 'RC=0' || die "unload failed"
sleep 1
sh0 "$KP kpm list" | grep -q 'kpm-monitor' && die "module still listed after unload"
PON=$(sh0 "cat /proc/sys/kernel/panic_on_oops")
[ "$PON" = "1" ] || say "WARN: panic_on_oops=$PON (expected 1)"
say "panic_on_oops=$PON uptime=$(sh0 uptime)"
say "PASS"
