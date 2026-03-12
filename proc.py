#Read memory information from /proc.

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional


# ── System-wide ──

@dataclass
class MemInfo:
    total_kb: int = 0
    free_kb: int = 0
    available_kb: int = 0
    buffers_kb: int = 0
    cached_kb: int = 0
    swap_cached_kb: int = 0
    active_kb: int = 0
    inactive_kb: int = 0
    active_anon_kb: int = 0
    inactive_anon_kb: int = 0
    active_file_kb: int = 0
    inactive_file_kb: int = 0
    anon_pages_kb: int = 0
    mapped_kb: int = 0
    shmem_kb: int = 0
    slab_kb: int = 0
    s_reclaimable_kb: int = 0
    s_unreclaimable_kb: int = 0
    kernel_stack_kb: int = 0
    page_tables_kb: int = 0
    swap_total_kb: int = 0
    swap_free_kb: int = 0
    dirty_kb: int = 0
    writeback_kb: int = 0
    hugepages_total: int = 0
    hugepage_size_kb: int = 0

    @property
    def used_kb(self) -> int:
        # what the kernel calls "used": total minus free
        # includes page cache and buffers, so it's misleading
        return self.total_kb - self.free_kb

    @property
    def actually_used_kb(self) -> int:
        # total minus MemAvailable is what's genuinely unavailable
        return self.total_kb - self.available_kb

    @property
    def page_cache_kb(self) -> int:
        return self.cached_kb + self.buffers_kb

    @property
    def swap_used_kb(self) -> int:
        return self.swap_total_kb - self.swap_free_kb

    @property
    def hugepages_kb(self) -> int:
        return self.hugepages_total * self.hugepage_size_kb


# maps /proc/meminfo field names to our dataclass attributes
_MEMINFO_MAP = {
    "MemTotal":        "total_kb",
    "MemFree":         "free_kb",
    "MemAvailable":    "available_kb",
    "Buffers":         "buffers_kb",
    "Cached":          "cached_kb",
    "SwapCached":      "swap_cached_kb",
    "Active":          "active_kb",
    "Inactive":        "inactive_kb",
    "Active(anon)":    "active_anon_kb",
    "Inactive(anon)":  "inactive_anon_kb",
    "Active(file)":    "active_file_kb",
    "Inactive(file)":  "inactive_file_kb",
    "AnonPages":       "anon_pages_kb",
    "Mapped":          "mapped_kb",
    "Shmem":           "shmem_kb",
    "Slab":            "slab_kb",
    "SReclaimable":    "s_reclaimable_kb",
    "SUnreclaim":      "s_unreclaimable_kb",
    "KernelStack":     "kernel_stack_kb",
    "PageTables":      "page_tables_kb",
    "SwapTotal":       "swap_total_kb",
    "SwapFree":        "swap_free_kb",
    "Dirty":           "dirty_kb",
    "Writeback":       "writeback_kb",
    "HugePages_Total": "hugepages_total",
    "Hugepagesize":    "hugepage_size_kb",
}


def parse_meminfo(path: str = "/proc/meminfo") -> MemInfo:
    info = MemInfo()
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                if not parts:
                    continue
                key = parts[0].rstrip(":")
                attr = _MEMINFO_MAP.get(key)
                if attr and len(parts) >= 2:
                    try:
                        setattr(info, attr, int(parts[1]))
                    except ValueError:
                        pass
    except OSError:
        pass
    return info


# ── Per-process smaps ──

@dataclass
class Mapping:
    #One VMA (virtual memory area) entry from /proc/<pid>/smaps

    start: int = 0
    end: int = 0
    perms: str = ""
    path: str = ""   # empty = anonymous

    size_kb: int = 0
    rss_kb: int = 0
    pss_kb: int = 0
    shared_clean_kb: int = 0
    shared_dirty_kb: int = 0
    private_clean_kb: int = 0
    private_dirty_kb: int = 0
    referenced_kb: int = 0
    anonymous_kb: int = 0
    swap_kb: int = 0
    swap_pss_kb: int = 0

    @property
    def shared_kb(self) -> int:
        return self.shared_clean_kb + self.shared_dirty_kb

    @property
    def private_kb(self) -> int:
        return self.private_clean_kb + self.private_dirty_kb

    @property
    def is_heap(self) -> bool:
        return self.path == "[heap]"

    @property
    def is_stack(self) -> bool:
        return self.path.startswith("[stack")

    @property
    def is_anon(self) -> bool:
        return not self.path or self.path.startswith("[anon")

    @property
    def is_file(self) -> bool:
        return bool(self.path) and not self.path.startswith("[")

    @property
    def is_exec(self) -> bool:
        return "x" in self.perms

    @property
    def library_name(self) -> str:
        if self.is_file:
            return os.path.basename(self.path)
        return ""


_SMAPS_FIELDS = {
    "Size":          "size_kb",
    "Rss":           "rss_kb",
    "Pss":           "pss_kb",
    "Shared_Clean":  "shared_clean_kb",
    "Shared_Dirty":  "shared_dirty_kb",
    "Private_Clean": "private_clean_kb",
    "Private_Dirty": "private_dirty_kb",
    "Referenced":    "referenced_kb",
    "Anonymous":     "anonymous_kb",
    "Swap":          "swap_kb",
    "SwapPss":       "swap_pss_kb",
}

# address range line: "7f1234000000-7f1234100000 r--p 00000000 fd:01 12345  /path"
_VMA_RE = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)?$"
)


def _iter_smaps(path: str) -> Iterator[Mapping]:
    current: Optional[Mapping] = None
    try:
        with open(path) as f:
            for line in f:
                m = _VMA_RE.match(line)
                if m:
                    if current is not None:
                        yield current
                    current = Mapping(
                        start=int(m.group(1), 16),
                        end=int(m.group(2), 16),
                        perms=m.group(3),
                        path=m.group(4).strip() if m.group(4) else "",
                    )
                elif current is not None and ":" in line:
                    key, _, val = line.partition(":")
                    attr = _SMAPS_FIELDS.get(key.strip())
                    if attr:
                        try:
                            setattr(current, attr, int(val.strip().split()[0]))
                        except (ValueError, IndexError):
                            pass
    except OSError:
        pass
    if current is not None:
        yield current


@dataclass
class ProcessMemory:
    pid: int
    name: str = ""
    cmdline: str = ""

    rss_kb: int = 0
    pss_kb: int = 0
    shared_kb: int = 0
    private_kb: int = 0
    swap_kb: int = 0

    heap_kb: int = 0
    stack_kb: int = 0
    mapped_files_kb: int = 0
    anon_kb: int = 0

    # basename -> kB, for the top-N libs breakdown
    lib_rss: Dict[str, int] = field(default_factory=dict)

    @property
    def rss_mb(self) -> float:
        return self.rss_kb / 1024

    @property
    def pss_mb(self) -> float:
        return self.pss_kb / 1024

    @property
    def shared_mb(self) -> float:
        return self.shared_kb / 1024

    @property
    def private_mb(self) -> float:
        return self.private_kb / 1024

    @property
    def swap_mb(self) -> float:
        return self.swap_kb / 1024


def _read_name(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError:
        return ""


def _read_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return raw.replace(b"\x00", b" ").decode(errors="replace").strip()[:200]
    except OSError:
        return ""


def parse_process(pid: int) -> Optional[ProcessMemory]:
    """
    Build a ProcessMemory by reading /proc/<pid>/smaps.
    Returns None if the process is gone or unreadable.
    """
    smaps_path = f"/proc/{pid}/smaps"
    if not os.path.exists(smaps_path):
        return None

    proc = ProcessMemory(
        pid=pid,
        name=_read_name(pid),
        cmdline=_read_cmdline(pid),
    )

    for m in _iter_smaps(smaps_path):
        proc.rss_kb     += m.rss_kb
        proc.pss_kb     += m.pss_kb
        proc.shared_kb  += m.shared_kb
        proc.private_kb += m.private_kb
        proc.swap_kb    += m.swap_kb

        if m.is_heap:
            proc.heap_kb += m.rss_kb
        elif m.is_stack:
            proc.stack_kb += m.rss_kb
        elif m.is_file:
            proc.mapped_files_kb += m.rss_kb
            lib = m.library_name
            if lib:
                proc.lib_rss[lib] = proc.lib_rss.get(lib, 0) + m.rss_kb
        else:
            proc.anon_kb += m.rss_kb

    return proc


def iter_processes() -> Iterator[ProcessMemory]:
    """Walk /proc and yield one ProcessMemory per readable process."""
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        proc = parse_process(int(entry.name))
        if proc is not None and proc.rss_kb > 0:
            yield proc


# ── Kernel slab ──

@dataclass
class SlabEntry:
    name: str
    active_objs: int
    num_objs: int
    obj_size: int        # bytes
    pages_per_slab: int
    num_slabs: int

    @property
    def total_kb(self) -> int:
        return (self.num_slabs * self.pages_per_slab * 4096) // 1024


def parse_slabinfo(path: str = "/proc/slabinfo") -> List[SlabEntry]:
    """Parse /proc/slabinfo. Needs root on most systems; returns [] otherwise."""
    entries: List[SlabEntry] = []
    try:
        with open(path) as f:
            for line in f:
                if line.startswith("#") or line.startswith("slabinfo"):
                    continue
                parts = line.split()
                if len(parts) < 6:
                    continue
                try:
                    entries.append(SlabEntry(
                        name=parts[0],
                        active_objs=int(parts[1]),
                        num_objs=int(parts[2]),
                        obj_size=int(parts[3]),
                        pages_per_slab=int(parts[5]),
                        num_slabs=int(parts[14]) if len(parts) > 14 else 0,
                    ))
                except (ValueError, IndexError):
                    pass
    except OSError:
        pass
    return sorted(entries, key=lambda e: -e.total_kb)
