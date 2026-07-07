# memory-analysis

<img width="1249" height="683" alt="image" src="https://github.com/user-attachments/assets/da97331c-ecb6-4855-9dde-f8009ce7e7ff" />

Diagnoses the "OOM with plenty of free RAM" failure pattern: unbounded kernel
slab growth (e.g. filesystem inode caches on large-namespace object-storage
hosts), SLUB merged-cache misattribution, physical memory fragmentation, and
the blind spot where the OOM killer shoots the largest userspace process even
though the kernel itself owns the memory.

## Build & run

```bash
go build -o memory-analysis .
sudo ./memory-analysis                 # full analysis, 10s sample window
sudo ./memory-analysis -sample 30s     # longer growth/trace window
sudo ./memory-analysis -no-trace       # strictly read-only, never touches tracefs
./memory-analysis                      # non-root: partial (no slabinfo/tracing)
```

Flags: `-sample` (default `10s`, `0` disables the window), `-no-trace`,
`-top-slabs`, `-top-procs`, `-culprits` (default 3).

## Live trace mode

```bash
sudo ./memory-analysis live                # 5s refresh
sudo ./memory-analysis live -interval 2s
```

A 2x2 full-screen grid (Ctrl-C quits; tracefs and the terminal are
restored on any exit). Header shows total event rate and ring-buffer
drops (`LOST`).

- **Top-left: slab cache growth** — per-cache object counts with size
  deltas for the current window and cumulative since start, sorted by
  total growth. A cache marching up here is your live culprit.
- **Top-right: memory / reclaim activity** — MemFree/MemAvailable/
  SReclaimable/SUnreclaim with window deltas, plus vmstat counters:
  pgscan/pgsteal (kswapd vs direct — direct reclaim highlighted, it means
  allocations are stalling), compaction stall/success/fail, oom_kill
  (red when nonzero), major faults.
- **Bottom-left: top allocation sites** — hottest kernel allocation
  functions in the last interval (all kmem events, unfiltered) with
  rates, bytes, and the allocating processes (`comm:pid`).
- **Bottom-right: fragmentation, zone Normal** — usable free blocks per
  order (excluding reserves) with per-window trend, max usable order
  (red when order-3 becomes unavailable — the OOM-with-free-memory
  precursor), and the highatomic reserve size.

## What it reports

1. **System memory overview** — `/proc/meminfo` broken down against total
   RAM, including the reclaimable/unreclaimable slab split and untracked
   remainder.
2. **Slab caches** — top caches by size from `/proc/slabinfo`, each flagged
   reclaimable/unreclaimable and annotated with its SLUB merge group from
   `/sys/kernel/slab` symlinks.
3. **Lockstep detection** — caches whose object counts match within 3%
   (≥1M objects). This is the signature of companion allocations (one per
   object of a parent cache, e.g. per-inode LSM blobs and XFS attr forks
   tracking `xfs_inode`) that are freed together with the parent.
4. **Process allocations** — every process ranked exactly as the kernel's
   `oom_badness()` would (RSS + swap + page tables), with `oom_score_adj`
   immunity and a count of BPF/perf-event fds (EDR/tracing agents).
5. **Slab by cgroup** — ties slab memory to processes: `SLAB_ACCOUNT`
   caches (inode, dentry, most named caches) are charged to the allocating
   cgroup (`memory.stat`), shown as a tree with member PIDs and the
   unaccounted remainder. This is the closest the kernel offers to
   "which process owns this slab" — note objects can outlive the charger.
6. **Fragmentation** — buddy allocator state per zone; with root, the exact
   per-order availability for _normal_ allocations (excluding the
   HighAtomic/CMA reserves, via `/proc/pagetypeinfo`) plus the share of
   Unmovable pageblocks that compaction cannot fix.
7. **Culprit deep-dive + live attribution** — for the top-N caches:
   merge-group membership, growth over the sample window, and (root only)
   a live sample of kmem tracepoints filtered to the culprit size classes,
   aggregated by allocating kernel function and process (`comm:pid`,
   thread ids resolved to process ids via `/proc`).
8. **Summary** — severity-flagged verdicts, including the predicted OOM
   victim and whether killing it can even help.

## Identifying the EXACT struct behind a slab name

`slabtop`/`slabinfo` names are unreliable: SLUB merges same-size caches and
reports the whole group under the first-registered name (e.g. 85M `xfs_ifork`
objects reported as `bio_crypt_ctx`). This tool resolves that three ways:

- **Alias groups** (always): lists every cache name sharing the group, from
  `/sys/kernel/slab` — the candidate set.
- **Live tracing** (root, default): the `call_site` of each allocation names
  the allocating kernel function (`security_inode_alloc` →
  `lsm_inode_cache`), which is exact — but only for allocations happening
  during the window.
- **`alloc_calls`** (only if booted with `slub_debug=U`): exact attribution
  of _historical_ allocations, printed automatically when available.

For permanently honest accounting on a debug host, boot with `slub_nomerge`.

## Safety

The only kernel state ever modified is tracefs (four `kmem` event `enable`
and `filter` files) during the sample window. Original contents are recorded
before the first write and restored in reverse order on: normal exit, error
paths, panics (via defer), and SIGINT/SIGTERM/SIGHUP. Only SIGKILL can skip
restoration. `-no-trace` guarantees zero writes anywhere.
