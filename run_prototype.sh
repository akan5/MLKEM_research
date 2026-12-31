#!/usr/bin/env bash
# run_prototype.sh: a series of harness runs with process memory dumps via gcore.
#
# For each key pair: start the harness, take the "0 s" dump right after the key is
# destroyed, send SIGUSR1 (start of simulated heap activity), wait WAIT seconds,
# take the "WAIT s" dump, send SIGTERM. Modes zero and nozero alternate, so that
# start time is not confounded with the mode.
#
# Usage (gcore needs permission to trace the process, hence sudo):
#   sudo bash run_prototype.sh                 # N=100 pairs per mode, WAIT=60, PARALLEL=4
#   sudo N=5 WAIT=10 bash run_prototype.sh     # short trial run
#
# Variables: N (pairs per mode), WAIT (seconds between dumps), PARALLEL (concurrent runs),
#            CHURN (1 = simulated heap activity, 0 = none), OUT (output directory),
#            HARNESS (path to the harness binary).
# Output: OUT/<mode>/<NNN>/{dk.bin, ss.bin, core_t0, core_tWAIT, out.txt},
#         OUT/runs.tsv (run log), OUT/env.txt (environment).
# dk.bin and the dumps contain test keys: the runs/ directory is not committed.
set -euo pipefail

N="${N:-100}"
WAIT="${WAIT:-60}"
PARALLEL="${PARALLEL:-4}"
CHURN="${CHURN:-1}"
OUT="${OUT:-runs}"
HARNESS="${HARNESS:-./harness}"

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: gcore needs permission to trace the process." >&2
  exit 1
fi
command -v gcore >/dev/null || { echo "gcore not found: sudo apt install gdb" >&2; exit 1; }
[[ -x "$HARNESS" ]] || { echo "Harness $HARNESS not found: build harness.c (see README)" >&2; exit 1; }

mkdir -p "$OUT"
{
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -r)"
  echo "os: $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "gcc: $(gcc --version | head -1)"
  echo "gdb: $(gdb --version | head -1)"
  echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "glibc: $(ldd --version 2>&1 | head -1)"
  echo "virtualization: $(systemd-detect-virt 2>/dev/null || echo none)"
  echo "harness_sha256: $(sha256sum "$HARNESS" | cut -d' ' -f1)"
  echo "N=$N WAIT=$WAIT PARALLEL=$PARALLEL CHURN=$CHURN"
} > "$OUT/env.txt"
printf 'mode\trun\tpid\tt_destroyed\tt_dump0\tt_dump1\tstatus\n' > "$OUT/runs.tsv"

now() { date +%s.%N; }

run_one() {
  local mode="$1" i="$2"
  local dir; dir="$OUT/$mode/$(printf '%03d' "$i")"
  mkdir -p "$dir"
  "$HARNESS" "$mode" "$dir" "$CHURN" > "$dir/out.txt" 2>&1 &
  local pid=$! status=ok t_d="" t0="" t1=""

  for _ in $(seq 100); do
    grep -q '^DESTROYED' "$dir/out.txt" 2>/dev/null && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if ! grep -q '^DESTROYED' "$dir/out.txt" 2>/dev/null; then
    status=no_destroyed
    kill -TERM "$pid" 2>/dev/null || true
  else
    t_d=$(now)
    t0=$(now)
    if gcore -o "$dir/core_t0" "$pid" >/dev/null 2>&1; then
      mv "$dir/core_t0.$pid" "$dir/core_t0" || status=dump0_failed
    else
      status=dump0_failed
    fi
    kill -USR1 "$pid" 2>/dev/null || status=harness_died
    sleep "$WAIT"
    t1=$(now)
    if gcore -o "$dir/core_t$WAIT" "$pid" >/dev/null 2>&1; then
      mv "$dir/core_t$WAIT.$pid" "$dir/core_t$WAIT" || status=dump1_failed
    else
      status=dump1_failed
    fi
    kill -TERM "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$i" "$pid" "$t_d" "$t0" "$t1" "$status" >> "$OUT/runs.tsv"
}

total=$((2 * N)); done_count=0
for i in $(seq 1 "$N"); do
  for mode in zero nozero; do
    while (( $(jobs -rp | wc -l) >= PARALLEL )); do wait -n || true; done
    run_one "$mode" "$i" &
    done_count=$((done_count + 1))
    printf '\rStarted %d of %d' "$done_count" "$total" >&2
  done
done
wait
echo >&2
# Files were created as root; hand them back to the user who invoked sudo.
if [[ -n "${SUDO_USER:-}" ]]; then chown -R "$SUDO_USER": "$OUT"; fi
echo "Done: $OUT/runs.tsv" >&2
awk -F'\t' 'NR>1 {c[$7]++} END {for (s in c) printf "  %s: %d\n", s, c[s]}' "$OUT/runs.tsv" >&2
