#!/bin/sh
# kpm-monitor 真机回归脚本（v7.0.6+）
# 用法: tools/device_regression.sh <adb-serial> <kpm-monitor.kpm> [p2_probe32] [p2_probe_vec]
# 步骤: 连接 -> 推送 -> 加载 -> 校验 resolve/selftest -> 触发事件 -> dump -> full cap
#       -> (可选) 32 位探针 + extra 解钩/重挂 + 向量读全量流 -> 卸载 -> 检查 panic_on_oops/kpm list
# 退出码 0 表示全部通过；任何一步失败立即非零退出。不会修改 panic_on_oops，也不配置开机自启。
set -e
SERIAL="${1:?usage: device_regression.sh <serial> <kpm-monitor.kpm>}"
KPM="${2:?usage: device_regression.sh <serial> <kpm-monitor.kpm>}"
PROBE32="${3:-}"
PROBE_VEC="${4:-}"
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

if [ -n "$PROBE32" ]; then
  say "32-bit compat probe"
  [ -f "$PROBE32" ] || die "probe32 not found: $PROBE32"
  adb_s push "$PROBE32" /data/local/tmp/kpm_probe32 >/dev/null
  sh0 "chmod 755 /data/local/tmp/kpm_probe32; \
       $KP kpm ctl0 kpm-monitor extra=1 >/dev/null; \
       $KP kpm ctl0 kpm-monitor clear >/dev/null; \
       $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
       su 10167 /data/local/tmp/kpm_probe32 >/dev/null" >/dev/null || true
  "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix p32 >/dev/null \
    || die "p32 dump failed"
  PBIN=$(ls -t "$OUTDIR"/p32_*.bin 2>/dev/null | head -1)
  POUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$PBIN" all 2>/dev/null || true)
  echo "$POUT" | grep -q 'kpm_probe32' || die "probe32 events missing"
  echo "$POUT" | grep -q '\[32b\]' || die "compat tag [32b] missing"
  echo "$POUT" | grep -q 'PREAD' || die "aarch32 pread64 event missing"
  echo "$POUT" | grep -q 'GETDENTS' || die "compat getdents event missing"
  echo "$POUT" | grep -q 'DIRENT' || die "compat DIRENT missing"
  echo "$POUT" | grep -q '/nonexistent_kpm_probe' || die "compat execveat path event missing"
  say "compat: $(echo "$POUT" | grep -c '\[32b\]') tagged events"

  say "extra=0 unhook / extra=1 rehook"
  sh0 "$KP kpm ctl0 kpm-monitor extra=0 >/dev/null; \
       $KP kpm ctl0 kpm-monitor clear >/dev/null; \
       $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
       su 10167 /data/local/tmp/kpm_probe32 >/dev/null; \
       $KP kpm ctl0 kpm-monitor extra=1 >/dev/null" >/dev/null || true
  "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix off >/dev/null \
    || die "extra0 dump failed"
  OBIN=$(ls -t "$OUTDIR"/off_*.bin 2>/dev/null | head -1)
  OOUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$OBIN" all 2>/dev/null || true)
  echo "$OOUT" | grep -q 'kpm_probe32' || die "extra0 probe32 events missing"
  echo "$OOUT" | grep -qE 'MPROTECT|MMAP' && die "extra=0 still emitted EXTRA events"
  sh0 "$KP kpm ctl0 kpm-monitor extra=1 >/dev/null; \
       $KP kpm ctl0 kpm-monitor clear >/dev/null; \
       $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
       su 10167 /data/local/tmp/kpm_probe32 >/dev/null" >/dev/null || true
  "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix on >/dev/null \
    || die "extra1 dump failed"
  ONBIN=$(ls -t "$OUTDIR"/on_*.bin 2>/dev/null | head -1)
  ONOUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$ONBIN" all 2>/dev/null || true)
  echo "$ONOUT" | grep -q 'MPROTECT' || die "extra=1 rehook did not restore EXTRA events"
  say "extra rehook OK"
  adb_s shell rm -f /data/local/tmp/kpm_probe32 >/dev/null 2>&1 || true
fi

if [ -n "$PROBE_VEC" ]; then
  say "vector read full-content streams (readv/preadv/preadv2)"
  [ -f "$PROBE_VEC" ] || die "probe_vec not found: $PROBE_VEC"
  adb_s push "$PROBE_VEC" /data/local/tmp/kpm_probe_vec >/dev/null
  EXP=$("$PY" -c "import hashlib;print(hashlib.sha256(b'\\0'*100000).hexdigest()[:16])")
  for MODE in readv preadv preadv2; do
    sh0 "chmod 755 /data/local/tmp/kpm_probe_vec; \
         dd if=/dev/zero of=/data/local/tmp/vec_full.bin bs=1000 count=100 2>/dev/null; \
         chmod 644 /data/local/tmp/vec_full.bin; \
         $KP kpm ctl0 kpm-monitor clear >/dev/null; \
         $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullpath=vec_full >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullcap=131072 >/dev/null; \
         $KP kpm ctl0 kpm-monitor full=1 >/dev/null; \
         su 10167 /data/local/tmp/kpm_probe_vec $MODE /data/local/tmp/vec_full.bin >/dev/null; \
         $KP kpm ctl0 kpm-monitor full=0 >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullpath= >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullcap=0 >/dev/null" >/dev/null || true
    "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix "vec_$MODE" >/dev/null \
      || die "vec $MODE dump failed"
    VBIN=$(ls -t "$OUTDIR"/vec_${MODE}_*.bin 2>/dev/null | head -1)
    VOUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$VBIN" read 2>/dev/null || true)
    echo "$VOUT" | grep -q 'bytes=100000' || die "$MODE stream incomplete: $(echo "$VOUT" | grep '^===' | head -1)"
    echo "$VOUT" | grep -q "sha256=$EXP" || die "$MODE sha256 mismatch (expect $EXP): $(echo "$VOUT" | grep '^===' | head -1)"
    say "$MODE: $(echo "$VOUT" | grep '^===' | head -1)"
  done
  say "content-range fetch (sendfile/copy_file_range/splice/mmap)"
  for CMODE in sendfile copyrange splice mmap; do
    sh0 "dd if=/dev/zero of=/data/local/tmp/vec_full.bin bs=1000 count=100 2>/dev/null; \
         chmod 644 /data/local/tmp/vec_full.bin; \
         touch /data/local/tmp/vec_copy.bin; chmod 666 /data/local/tmp/vec_copy.bin; \
         $KP kpm ctl0 kpm-monitor clear >/dev/null; \
         $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullpath=vec_full >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullcap=131072 >/dev/null; \
         $KP kpm ctl0 kpm-monitor full=1 >/dev/null; \
         su 10167 /data/local/tmp/kpm_probe_vec $CMODE /data/local/tmp/vec_full.bin >/dev/null; \
         $KP kpm ctl0 kpm-monitor full=0 >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullpath= >/dev/null; \
         $KP kpm ctl0 kpm-monitor fullcap=0 >/dev/null; rm -f /data/local/tmp/vec_copy.bin" >/dev/null || true
    "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix "cr_$CMODE" >/dev/null \
      || die "cr $CMODE dump failed"
    CBIN=$(ls -t "$OUTDIR"/cr_${CMODE}_*.bin 2>/dev/null | head -1)
    COUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$CBIN" all 2>/dev/null || true)
    echo "$COUT" | grep -q 'CONTENT_RANGE' || die "$CMODE CONTENT_RANGE event missing"
    ROUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$CBIN" read 2>/dev/null || true)
    echo "$ROUT" | grep -q 'bytes=100000' || die "$CMODE fetched content incomplete: $(echo "$ROUT" | grep '^===' | head -2)"
    echo "$ROUT" | grep -q "sha256=$EXP" || die "$CMODE fetched sha mismatch (expect $EXP)"
    say "$CMODE: $(echo "$ROUT" | grep '^===' | head -1)"
  done
  say "process_vm_writev"
  sh0 "$KP kpm ctl0 kpm-monitor clear >/dev/null; \
       $KP kpm ctl0 kpm-monitor uid=10167 >/dev/null; \
       su 10167 /data/local/tmp/kpm_probe_vec pvmw >/dev/null" >/dev/null || true
  "$PY" "$ROOT/tools/kpmmon.py" -s "$SERIAL" --su dump --output-dir "$OUTDIR" --prefix pvmw >/dev/null \
    || die "pvmw dump failed"
  WBIN=$(ls -t "$OUTDIR"/pvmw_*.bin 2>/dev/null | head -1)
  WOUT=$("$PY" "$ROOT/tools/kpmmon_show.py" "$WBIN" all 2>/dev/null || true)
  echo "$WOUT" | grep -q 'PROCVMWRITE' || die "PROCVMWRITE event missing"
  say "pvmw: $(echo "$WOUT" | grep PROCVMWRITE | head -1)"
  sh0 "rm -f /data/local/tmp/vec_full.bin /data/local/tmp/kpm_probe_vec" >/dev/null 2>&1 || true
fi

say "unload"
sh0 "$KP kpm unload kpm-monitor; echo RC=\$?" | grep -q 'RC=0' || die "unload failed"
sleep 1
sh0 "$KP kpm list" | grep -q 'kpm-monitor' && die "module still listed after unload"
PON=$(sh0 "cat /proc/sys/kernel/panic_on_oops")
[ "$PON" = "1" ] || say "WARN: panic_on_oops=$PON (expected 1)"
say "panic_on_oops=$PON uptime=$(sh0 uptime)"
say "PASS"
