# Benchmark on a rented Google machine

The laptop cannot settle the decision-latency targets: two identical runs a minute apart
gave a p99 of 3.7 ms and 78.8 ms (`docs/benchmarks.md`). This is the plan for one pass on
a machine with nothing else on it, paid for by Google Cloud's free trial credit.

## The plan, written before any run

- **Machine:** Google Compute Engine `c4a-standard-8`, Debian 13. On C4A each vCPU is an
  entire core, so its 8 vCPUs are 8 cores. On most other types 8 vCPUs are 4 cores.
- **Load:** the same as on the laptop: 8 worker processes, 8,000 decisions a second
  offered, 20 s, same seed.
- **Order:** the full benchmark once, the latency part five times on its own, the commit
  part once. One pass. No extra runs, and every run is published.
- **Rule:** the latency targets (p99 at most 5 ms, p99.9 at most 20 ms) count as met on
  this machine only if **all six** latency measurements meet both.
- **If a run breaks** (the machine stops, a package will not install), that is reported,
  and the pass is started again from the beginning on a new machine.

Differences from the laptop that the results must state: a different processor, Linux
instead of macOS, a Python 3.13 build from Debian, and a network disk, which makes the
durable commit figures a property of that disk. The physical host is shared with other
customers; `load.log` records the time taken from this machine ("steal").

The result describes that machine under synthetic load. It is not a claim about production.

## The backup, written on 2026-12-28 before any run

**Done on 2026-12-30: 4 of 6 runs met both targets, so they count as missed**
(`docs/benchmarks.md`). The laptop was not restarted first, which the plan asked for.

**In use since 2026-12-28:** the owner's Google trial had ended and the budget is $0, so no
Google machine was created and the laptop pass is the one that counts. In Terminal, after
the restart:

```bash
bash ~/code/anumati/build/laptop-bench/anumati-bench/run.sh
```

If the Google trial cannot create the machine, the same pass runs on the laptop straight
after a restart, with Claude, browsers, Docker and Zoom closed (the script does not start
while any of them is open). The load, the order, the single pass and the rule are
unchanged. **Only one of the two is run:** if the Google pass finishes, met or missed, the
laptop pass is not used to try again.

On the laptop the script waits up to 5 minutes before each part for other programs to use
under 30% of one core, starts anyway after that, and records the busiest programs every
15 s. macOS background work cannot be ruled out, only recorded. If the targets are missed
there, they stay marked as missed and there is no further laptop run.

## What leaves the laptop

`PYTHONPATH=src python3 tools/cloud_bench.py` builds `build/cloud-bench/anumati-bench.tgz`:
the modules the benchmark loads, two frozen files, the pinned package
versions and the run script. No git history, tests, docs, keys or names of people.
The owner uploads it. Deleting the machine deletes the copy on its disk.

## Steps for the owner

1. **Start the trial** at `cloud.google.com/free`. Do not press "Upgrade" or "Activate
   full account": that is what turns on real billing.
2. **Create the machine:** Compute Engine, VM instances, Create instance.
   - Machine configuration: series **C4A**, type **c4a-standard-8** (8 vCPU, 32 GB).
     Any US region that offers it.
   - OS and storage: **Debian 13 (trixie)**, the Arm64 version. Keep the smallest disk
     offered.
   - Leave everything else as it is. Read the price shown, then Create.
   - If it says the quota is exceeded, stop there. A trial cannot raise its quota.
3. **Upload:** press **SSH** in the machine's row. In the window that opens, use the
   upload icon and choose `anumati-bench.tgz`.
4. **Run**, in the same window:

   ```bash
   tar xzf anumati-bench.tgz && cd anumati-bench && bash run.sh
   ```

   It ends with FINISHED. If the window closes, the run carries on.
5. **Download:** use the download icon with the path
   `anumati-bench/anumati-results.tgz`.
6. **Delete the machine:** VM instances, select it, Delete. Its disk goes with it by
   default. Then check that Compute Engine, Disks is empty.
