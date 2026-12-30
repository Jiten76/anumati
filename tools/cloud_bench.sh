#!/usr/bin/env bash
# Runs the benchmark plan in docs/cloud-benchmark.md, from the unpacked package: bash run.sh
# On a rented Linux machine it installs Python packages there first. On the laptop it
# uses the repo's own Python, installs nothing, and starts only with the big apps closed.
# It writes anumati-results.tgz and collects no host name, account, project or address.
set -u
cd "$(dirname "$0")" || exit 2
WORKERS=8
RUNS=${RUNS:-5}
SECONDS_EACH=${SECONDS_EACH:-20}
SETTLE_TRIES=${SETTLE_TRIES:-60}
OUT=results
MAC=; [ "$(uname -s)" = Darwin ] && MAC=1
[ -n "$MAC" ] && [ -z "${PY:-}" ] && PY=../../../.venv/bin/python  # build/laptop-bench/anumati-bench is inside the repo

if [ "${1:-}" != "--inside" ]; then
  if [ -e "$OUT" ]; then
    echo "STOP: a results folder is already here. The plan is one pass, so nothing was started."; exit 2
  fi
  if [ "$(uname -s)" = Linux ] && [ "$(nproc)" -lt "$WORKERS" ]; then
    echo "STOP: this machine has $(nproc) cores and the plan needs $WORKERS. Nothing was started."; exit 2
  fi
  if [ -n "$MAC" ]; then
    [ -x "$PY" ] || { echo "STOP: no Python at $PY. Nothing was started."; exit 2; }
    pmset -g batt | head -1 | grep -q "AC Power" || { echo "STOP: plug the laptop in first. Nothing was started."; exit 2; }
    open=
    for app in Claude "Google Chrome" Safari Docker zoom.us; do
      ps -Ao comm | grep -q "/$app\.app/Contents/MacOS/" && open="$open  $app"
    done
    if [ -n "$open" ] && [ -z "${ALLOW_APPS:-}" ]; then
      echo "STOP: still open:$open. Quit these, then run the same command again. Nothing was started."; exit 2
    fi
  fi
  mkdir "$OUT"
  # Keeps going if the browser window closes; the window only watches the log.
  : > "$OUT/progress.log"  # exists before the window starts watching it
  nohup bash run.sh --inside >> "$OUT/progress.log" 2>&1 &
  pid=$!
  echo "Started. It keeps running if this window closes. To watch again: tail -f $OUT/progress.log"
  tail -n +1 -f "$OUT/progress.log" & t=$!
  wait "$pid"; code=$?
  sleep 1; kill "$t" 2>/dev/null
  exit "$code"
fi

fail(){ echo "STOPPED: $1"; exit 1; }

if [ -z "${PY:-}" ]; then
  echo "Installing Python packages on this machine..."
  sudo apt-get update -qq && sudo apt-get install -y -qq python3-venv >/dev/null || fail "could not install python3-venv"
  python3 -m venv venv || fail "could not make the Python environment"
  venv/bin/pip install -q --only-binary :all: -r requirements.txt || fail "could not install the Python packages"
  PY=venv/bin/python
fi
export PYTHONPATH=src

[ -n "$MAC" ] && { caffeinate -ims -w $$ & }  # no sleep until this script ends

{ echo "package: $(cat COMMIT)"; date -u +"started %Y-%m-%dT%H:%MZ"; uname -srm; "$PY" -V
  [ -n "$MAC" ] && { sysctl -n machdep.cpu.brand_string hw.ncpu hw.memsize; pmset -g therm; sysctl -n kern.boottime; }
  grep PRETTY_NAME /etc/os-release; lscpu; grep MemTotal /proc/meminfo; lsblk -d -o NAME,SIZE,MODEL,ROTA; } > "$OUT/machine.txt" 2>/dev/null

busiest(){ ps -Ao %cpu,comm -r | awk 'NR>1 && NR<8 {n=split($0,a,"/"); printf "%s %s; ", $1, a[n]}'; }
others(){ ps -Ao %cpu,comm | awk '!/[Pp]ython/ {s+=$1} END {print int(s)}'; }  # percent of one core

# On Linux: time the host gave to other customers ("steal") and load, every 5 s.
# On the laptop: load and the busiest programs, every 15 s.
if [ -n "$MAC" ]; then
( while :; do echo "$(date -u +%T) $(sysctl -n vm.loadavg) | $(busiest)"; sleep 15; done ) > "$OUT/load.log" 2>/dev/null &
else
( while :; do echo "$(date -u +%T) $(cat /proc/loadavg) | $(head -1 /proc/stat)"; sleep 5; done ) > "$OUT/load.log" 2>/dev/null &
fi
sampler=$!
trap 'kill $sampler 2>/dev/null' EXIT

settle(){ # wait for the machine's own work to end, 5 minutes at most
  if [ -n "$MAC" ]; then # a Mac's load average never falls to a server's, so look at the programs
    local quiet=0
    for _ in $(seq "$SETTLE_TRIES"); do
      [ "$(others)" -lt 30 ] && quiet=$((quiet + 1)) || quiet=0
      [ "$quiet" -ge 3 ] && break
      sleep 5
    done
    echo "other programs before this part: $(others)% of one core"
    return
  fi
  for _ in $(seq "$SETTLE_TRIES"); do
    "$PY" -c 'import os,sys; sys.exit(os.getloadavg()[0] >= 1.0)' && break
    sleep 5
  done
}
part(){ # name, then the benchmark's arguments
  local name=$1; shift
  settle
  echo; echo "== $name ($(date -u +%T) UTC)"
  "$PY" -m anumati.bench --workers "$WORKERS" --seconds "$SECONDS_EACH" --report "$OUT/$name.json" "$@" > "$OUT/$name.log" 2>&1
  local code=$?
  cat "$OUT/$name.log"
  [ -s "$OUT/$name.json" ] || fail "$name did not finish (exit $code)"
}

[ -n "$MAC" ] && echo "Waiting for the laptop to go quiet (up to 5 minutes). Please leave it alone until FINISHED."
part full
for i in $(seq "$RUNS"); do part "latency-$i" --only latency; done
part commit --only commit

"$PY" - "$OUT" "$RUNS" <<'P'
import json, sys
out, runs = sys.argv[1], int(sys.argv[2])
rows = [("full run", json.load(open(f"{out}/full.json"))["latency"])]
rows += [(f"on its own, {i}", json.load(open(f"{out}/latency-{i}.json"))["latency"]) for i in range(1, runs + 1)]
print("\nDecision time in ms at %d a second (targets: 5 and 20)" % rows[0][1]["offered_per_s"])
for name, r in rows:
    ok = r["p99_ms"] <= 5 and r["p999_ms"] <= 20
    print(f"  {name:16} median {r['p50_ms']:8.3f}  slowest 1% {r['p99_ms']:8.3f}  slowest 0.1% {r['p999_ms']:8.3f}  {'met' if ok else 'missed'}")
met = sum(r["p99_ms"] <= 5 and r["p999_ms"] <= 20 for _, r in rows)
print(f"  both targets met in {met} of {len(rows)} runs; the plan counts them as met only if it is all of them")
P
kill $sampler 2>/dev/null; wait $sampler 2>/dev/null
tar -czf anumati-results.tgz "$OUT"
if [ -n "$MAC" ]; then echo; echo "FINISHED. You can open Claude again."
else echo; echo "FINISHED. Download anumati-results.tgz, then delete this machine."; fi
