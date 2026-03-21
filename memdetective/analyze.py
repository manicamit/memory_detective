"""
Turn raw /proc numbers into findings a person can act on.

The job here is not to display anything — just to look at the numbers,
apply some heuristics, and return a list of Finding objects ordered from
most to least important. The renderer deals with presentation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

from .proc import MemInfo, ProcessMemory, SlabEntry


class Severity(Enum):
    GOOD     = "good"
    INFO     = "info"
    WARNING  = "warning"
    CRITICAL = "critical"


@dataclass
class Finding:
    severity: Severity
    title: str
    detail: str
    metric: Optional[str] = None   # short string shown in the summary line


@dataclass
class MemorySnapshot:
    meminfo: MemInfo
    processes: List[ProcessMemory]
    slabs: List[SlabEntry]

    @property
    def total_rss_kb(self) -> int:
        return sum(p.rss_kb for p in self.processes)

    @property
    def total_pss_kb(self) -> int:
        return sum(p.pss_kb for p in self.processes)

    @property
    def rss_inflation_kb(self) -> int:
        # how much RSS overcounts vs PSS (the shared-library double-counting)
        return self.total_rss_kb - self.total_pss_kb

    @property
    def processes_by_rss(self) -> List[ProcessMemory]:
        return sorted(self.processes, key=lambda p: -p.rss_kb)

    @property
    def processes_by_pss(self) -> List[ProcessMemory]:
        return sorted(self.processes, key=lambda p: -p.pss_kb)

    def shared_library_totals(self) -> Dict[str, int]:
        """Aggregate RSS per library basename across all processes."""
        totals: Dict[str, int] = {}
        for proc in self.processes:
            for lib, kb in proc.lib_rss.items():
                totals[lib] = totals.get(lib, 0) + kb
        return dict(sorted(totals.items(), key=lambda x: -x[1]))


def _fmt(kb: int) -> str:
    mb = kb / 1024
    if mb >= 1024:
        return f"{mb / 1024:.1f} GB"
    if mb >= 100:
        return f"{mb:.0f} MB"
    return f"{mb:.1f} MB"


def _pct(part: int, whole: int) -> float:
    return (part / whole * 100) if whole else 0.0


def analyze(snap: MemorySnapshot) -> List[Finding]:
    """
    Return findings in descending priority order.
    Critical problems first, then warnings, then informational notes,
    then the all-clear if nothing is wrong.
    """
    findings: List[Finding] = []
    m = snap.meminfo
    total = m.total_kb

    if total == 0:
        return [Finding(Severity.CRITICAL, "cannot read /proc/meminfo", "No data available.")]

    avail_pct = _pct(m.available_kb, total)

    # overall memory pressure
    if avail_pct < 3:
        findings.append(Finding(
            Severity.CRITICAL,
            f"memory critically low -- {_fmt(m.available_kb)} ({avail_pct:.1f}%) available",
            f"The OOM killer may already be terminating processes. "
            f"Check `dmesg | grep -i oom` to see if anything has been killed.",
            metric=f"{_fmt(m.available_kb)} free",
        ))
    elif avail_pct < 10:
        findings.append(Finding(
            Severity.WARNING,
            f"memory pressure -- {_fmt(m.available_kb)} ({avail_pct:.1f}%) available",
            f"Kernel is likely reclaiming cache aggressively and may start swapping. "
            f"Applications can become noticeably slow at this point.",
            metric=f"{_fmt(m.available_kb)} free",
        ))

    # RSS inflation from shared mappings
    inflation = snap.rss_inflation_kb
    if inflation > 50 * 1024:
        findings.append(Finding(
            Severity.INFO,
            f"shared mappings inflate RSS by {_fmt(inflation)}",
            f"top and ps report {_fmt(snap.total_rss_kb)} total RSS, but processes "
            f"truly own {_fmt(snap.total_pss_kb)} (PSS). The {_fmt(inflation)} "
            f"difference is shared libraries (libc, libstdc++, etc.) counted once per "
            f"process but physically present in RAM only once. PSS is the accurate number.",
            metric=f"{_fmt(inflation)} overcounted",
        ))

    # page cache
    cache_kb = m.page_cache_kb
    cache_pct = _pct(cache_kb, total)
    if cache_kb > 100 * 1024:
        if avail_pct > 20:
            findings.append(Finding(
                Severity.GOOD,
                f"page cache {_fmt(cache_kb)} -- reclaimable, not wasted",
                f"Linux fills spare RAM with a disk-read cache. The kernel returns "
                f"every byte of it to processes immediately when needed -- it will "
                f"never cause an OOM. The `used` column in `free -h` includes this; "
                f"`available` does not.",
                metric=f"{_fmt(cache_kb)} reclaimable",
            ))
        else:
            findings.append(Finding(
                Severity.INFO,
                f"page cache down to {_fmt(cache_kb)} -- kernel is under pressure",
                f"The page cache has shrunk significantly, which means the kernel is "
                f"already reclaiming it. File I/O will be slower than usual.",
                metric=f"{_fmt(cache_kb)} cache",
            ))

    # kernel slab
    slab_kb = m.slab_kb
    if slab_kb > 200 * 1024:
        rec_kb   = m.s_reclaimable_kb
        unrec_kb = m.s_unreclaimable_kb
        unrec_pct = _pct(unrec_kb, slab_kb)
        if unrec_pct > 60:
            findings.append(Finding(
                Severity.WARNING,
                f"kernel slab {_fmt(slab_kb)} -- {_fmt(unrec_kb)} unreclaimable",
                f"The kernel keeps internal caches for directory entries (dentry), "
                f"file metadata (inode), and other objects. {_fmt(rec_kb)} of this "
                f"can be freed under pressure. The remaining {_fmt(unrec_kb)} "
                f"({unrec_pct:.0f}%) is locked and cannot be freed without a reboot. "
                f"A large unreclaimable slab often means a workload that creates "
                f"millions of short-lived files, or a kernel memory leak. "
                f"Run `sudo slabtop` to find the culprit cache.",
                metric=f"{_fmt(unrec_kb)} locked",
            ))
        else:
            findings.append(Finding(
                Severity.INFO,
                f"kernel slab {_fmt(slab_kb)} ({_fmt(rec_kb)} reclaimable)",
                f"Kernel object caches: dentries, inodes, network buffers. "
                f"{_fmt(rec_kb)} will be freed if processes need more RAM. "
                f"{_fmt(unrec_kb)} is fixed kernel overhead.",
                metric=f"{_fmt(slab_kb)} slab",
            ))

    # swap
    if m.swap_total_kb == 0:
        findings.append(Finding(
            Severity.INFO,
            "no swap configured",
            "If RAM fills up the OOM killer will terminate processes rather than "
            "swapping. A swapfile costs almost nothing on modern kernels with zswap "
            "enabled and acts as a useful safety net.",
        ))
    elif m.swap_used_kb == 0:
        findings.append(Finding(
            Severity.GOOD,
            "no swap in use",
            f"{_fmt(m.swap_total_kb)} swap available, none used. "
            f"Everything is running from RAM.",
        ))
    elif _pct(m.swap_used_kb, m.swap_total_kb) > 50:
        findings.append(Finding(
            Severity.WARNING,
            f"heavy swap usage: {_fmt(m.swap_used_kb)} of {_fmt(m.swap_total_kb)}",
            f"{_pct(m.swap_used_kb, m.swap_total_kb):.0f}% of swap is used. "
            f"Processes are being paged to disk. Expect latency spikes when those "
            f"pages are faulted back in.",
            metric=f"{_fmt(m.swap_used_kb)} swapped",
        ))
    else:
        findings.append(Finding(
            Severity.INFO,
            f"light swap usage: {_fmt(m.swap_used_kb)}",
            f"Some cold pages have been moved to swap to make room for cache. "
            f"Normal behaviour on a loaded system.",
            metric=f"{_fmt(m.swap_used_kb)} swapped",
        ))

    # dirty write buffer
    if m.dirty_kb > 500 * 1024:
        findings.append(Finding(
            Severity.WARNING,
            f"large dirty write buffer: {_fmt(m.dirty_kb)}",
            f"{_fmt(m.dirty_kb)} of data is waiting to be written to disk. "
            f"A sudden power loss would lose this data. When the kernel does flush "
            f"it, other I/O may stall. Tune vm.dirty_ratio if this is persistent.",
            metric=f"{_fmt(m.dirty_kb)} dirty",
        ))

    # huge pages can make RAM appear missing
    if m.hugepages_kb > 200 * 1024:
        findings.append(Finding(
            Severity.INFO,
            f"HugePages reserved: {_fmt(m.hugepages_kb)}",
            f"{m.hugepages_total} huge pages ({_fmt(m.hugepages_kb)}) are statically "
            f"reserved. They don't appear in normal free/used counters, which can "
            f"make RAM look 'missing'. Usually set by databases (PostgreSQL, Oracle).",
            metric=f"{_fmt(m.hugepages_kb)} hugepages",
        ))

    # per-process swap
    swapped = [(p, p.swap_kb) for p in snap.processes if p.swap_kb > 10 * 1024]
    swapped.sort(key=lambda x: -x[1])
    if swapped:
        worst = swapped[0]
        names = ", ".join(f"{p.name} ({_fmt(kb)})" for p, kb in swapped[:3])
        findings.append(Finding(
            Severity.WARNING,
            f"{len(swapped)} process(es) have pages in swap",
            f"Processes with swap: {names}. These will stall when the swapped pages "
            f"are next accessed. Worst: {worst[0].name} at {_fmt(worst[1])}.",
            metric=f"{_fmt(sum(kb for _, kb in swapped))} in swap",
        ))

    # verdict
    if not any(f.severity in (Severity.CRITICAL, Severity.WARNING) for f in findings):
        findings.append(Finding(
            Severity.GOOD,
            "nothing actually wrong",
            f"Memory is {_pct(m.actually_used_kb, total):.0f}% utilized but the "
            f"system is healthy. The page cache makes 'used' look high -- that's "
            f"Linux working as intended.",
        ))

    return findings


@dataclass
class Report:
    snap: MemorySnapshot
    findings: List[Finding]
    top_n: int = 10

    @property
    def top_processes(self) -> List[ProcessMemory]:
        return self.snap.processes_by_rss[:self.top_n]

    def overall_severity(self) -> Severity:
        for sev in (Severity.CRITICAL, Severity.WARNING, Severity.INFO, Severity.GOOD):
            if any(f.severity == sev for f in self.findings):
                return sev
        return Severity.GOOD
