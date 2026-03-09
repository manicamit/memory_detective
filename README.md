# memory-detective

Tells you why your RAM is full. Not numbers — an explanation.

```
$ memory-detective

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  MEMORY DETECTIVE  --  16.00 GB total  |  13.52 GB apparent  |  4.82 GB available (29.4%)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHERE YOUR RAM WENT
  ────────────────────────────────────────────────────────────────────────────────
  [████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░]  processes       4.1 GB  25.6%
  [████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░]  page cache     2.8 GB  17.5%
  [██░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░]  kernel slab     380 MB   2.3%
  [░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░]  free           4.82 GB  30.1%

  TOP PROCESSES
  ────────────────────────────────────────────────────────────────────────────────
       NAME                  RSS       PSS    SHARED   PRIVATE    SWAP
   1.  chrome :4821       1.28 GB   892 MB   420 MB   892 MB      --
   2.  Xorg :2103          486 MB   312 MB   174 MB   312 MB      --
   3.  code :3390          398 MB   280 MB   118 MB   280 MB    12 MB
   4.  python3 :1872       210 MB   198 MB    12 MB   198 MB      --
   5.  postgres :1201      144 MB    98 MB    46 MB    98 MB      --

  FINDINGS
  ────────────────────────────────────────────────────────────────────────────────
  i  Shared mappings inflate RSS by 712 MB
     top reports 2.51 GB total but processes truly own 1.78 GB (PSS). The 712 MB
     difference is shared libraries counted once per process but physically loaded
     once. PSS is the accurate number.

  +  Page cache 2.8 GB -- reclaimable, not wasted
     Linux fills spare RAM with a disk-read cache. The kernel returns it to apps
     instantly when needed. The 'used' column in free -h includes this; 'available'
     does not.

  i  Kernel slab 380 MB (170 MB unreclaimable)
     Kernel object caches: dentries, inodes, network buffers. 210 MB reclaimed
     under pressure. 170 MB is fixed kernel overhead.

  +  No swap in use
     All processes running from RAM.

  +  Nothing actually wrong
     Memory is 70% utilized but the system is healthy.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

`top` shows RSS. RSS double-counts shared libraries. Ten processes all loading
`libc` makes RSS count that memory ten times. PSS (Proportional Set Size) splits
shared pages by the number of users — that's the real number.

Page cache is not wasted memory. Linux uses free RAM to cache disk reads. The
kernel reclaims it immediately when a process needs more. `free -h` reporting 14 GB
"used" on a 16 GB machine is not a problem.

This tool reads `/proc` directly and explains what it finds.

## install

```
pip install memory-detective
```

or without installing:

```
python -m memdetective
```

## usage

```
memory-detective                  full report
memory-detective --watch          refresh every 2s
memory-detective --watch -i 5     refresh every 5s
memory-detective --pid 1234       one process only
memory-detective --top 20         show 20 processes instead of 10
memory-detective --json           machine-readable output
memory-detective --plain          force plain text if rich is installed
```

## how it works

Reads from `/proc` only. No external tools, no root required for basic usage.

```
/proc/meminfo           system-wide counters (total, free, cached, slab, swap, ...)
/proc/<pid>/smaps       per-process mapping breakdown (RSS, PSS, shared, private)
/proc/<pid>/comm        process name
/proc/<pid>/cmdline     full command line
/proc/slabinfo          kernel slab cache details (requires root)
```

`smaps` is the key file. For each virtual memory area it gives RSS and PSS
separately, which lets us show both the kernel's view and the accurate one.

## requirements

- Linux
- Python 3.8+
- no required dependencies
- `rich` for the nicer output format (optional)

Does not work on macOS or Windows. `/proc` is a Linux interface.
