#!/usr/bin/env bash
# Runs the benchmark plan in docs/cloud-benchmark.md on a rented Linux machine.
# The owner runs it there, from the unpacked package: bash run.sh
# It installs Python packages on that machine and writes anumati-results.tgz.
# It collects no host name, account, project or address.
set -u
cd "$(dirname "$0")" || exit 2
WORKERS=8
RUNS=${RUNS:-5}
SECONDS_EACH=${SECONDS_EACH:-20}
SETTLE_TRIES=${SETTLE_TRIES:-60}
OUT=results

if [ "${1:-}" != "--inside" ]; then
  if [ -e "$OUT" ]; then
    echo "STOP: a results folder is already here. The plan is one pass, so nothing was started."; exit 2
  fi
  if [ "$(uname -s)" = Linux ] && [ "$(nproc)" -lt "$WORKERS" ]; then
    echo "STOP: this machine has $(nproc) cores and the plan needs $WORKERS. Nothing was started."; exit 2
  fi
  mkdir "$OUT"
  # Keeps going if the browser window closes; the window only watches the log.
  nohup bash run.sh --inside > "$OUT/progress.log" 2>&1 &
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

{ echo "package: $(cat COMMIT)"; date -u +"started %Y-%m-%dT%H:%MZ"; uname -srm; "$PY" -V
  grep PRETTY_NAME /etc/os-release; lscpu; grep MemTotal /proc/meminfo; lsblk -d -o NAME,SIZE,MODEL,ROTA; } > "$OUT/machine.txt" 2>/dev/null

# Time the host gave to other customers ("steal") and load, every 5 s.
( while :; do echo "$(date -u +%T) $(cat /proc/loadavg) | $(head -1 /proc/stat)"; sleep 5; done ) > "$OUT/load.log" 2>/dev/null &
sampler=$!
trap 'kill $sampler 2>/dev/null' EXIT

settle(){ # wait for the machine's own start-up work to end, 5 minutes at most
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
echo; echo "FINISHED. Download anumati-results.tgz, then delete this machine."
tar -czf anumati-results.tgz "$OUT"
