"""
Tests for memory-detective.

Uses synthetic /proc files rather than live system data so they pass
anywhere and produce deterministic results.
"""

import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from memdetective.analyze import MemorySnapshot, Report, Severity, analyze
from memdetective.proc import (
    MemInfo,
    ProcessMemory,
    SlabEntry,
    _iter_smaps,
    parse_meminfo,
    parse_slabinfo,
)


# ── Fixture data ──────────────────────────────────────────────────────────────

MEMINFO = textwrap.dedent("""\
    MemTotal:       16384000 kB
    MemFree:          512000 kB
    MemAvailable:    2048000 kB
    Buffers:          204800 kB
    Cached:          3072000 kB
    SwapCached:            0 kB
    Active:          8192000 kB
    Inactive:        2048000 kB
    Active(anon):    5120000 kB
    Inactive(anon):        0 kB
    Active(file):    3072000 kB
    Inactive(file):  2048000 kB
    AnonPages:       5120000 kB
    Mapped:           409600 kB
    Shmem:                 0 kB
    Slab:             512000 kB
    SReclaimable:     307200 kB
    SUnreclaim:       204800 kB
    KernelStack:       20480 kB
    PageTables:        20480 kB
    SwapTotal:       8192000 kB
    SwapFree:        7987200 kB
    Dirty:             10240 kB
    Writeback:             0 kB
    HugePages_Total:       0
    Hugepagesize:       2048 kB
""")

SMAPS = textwrap.dedent("""\
    55a000000000-55a000010000 r--p 00000000 fd:01 12345  /usr/bin/myapp
    Size:                 64 kB
    Rss:                  64 kB
    Pss:                  32 kB
    Shared_Clean:         64 kB
    Shared_Dirty:          0 kB
    Private_Clean:         0 kB
    Private_Dirty:         0 kB
    Referenced:           64 kB
    Anonymous:             0 kB
    Swap:                  0 kB
    SwapPss:               0 kB
    55a000010000-55a000020000 rw-p 00010000 fd:01 12345  [heap]
    Size:                 64 kB
    Rss:                  48 kB
    Pss:                  48 kB
    Shared_Clean:          0 kB
    Shared_Dirty:          0 kB
    Private_Clean:         0 kB
    Private_Dirty:        48 kB
    Referenced:           48 kB
    Anonymous:            48 kB
    Swap:                  8 kB
    SwapPss:               8 kB
    7f0000000000-7f0000100000 r-xp 00000000 fd:01 99999  /lib/x86_64-linux-gnu/libc.so.6
    Size:               1024 kB
    Rss:                 512 kB
    Pss:                  64 kB
    Shared_Clean:        512 kB
    Shared_Dirty:          0 kB
    Private_Clean:         0 kB
    Private_Dirty:         0 kB
    Referenced:          512 kB
    Anonymous:             0 kB
    Swap:                  0 kB
    SwapPss:               0 kB
    7fff00000000-7fff00010000 rw-p 00000000 00:00 0  [stack]
    Size:                 64 kB
    Rss:                  32 kB
    Pss:                  32 kB
    Shared_Clean:          0 kB
    Shared_Dirty:          0 kB
    Private_Clean:         0 kB
    Private_Dirty:        32 kB
    Referenced:           32 kB
    Anonymous:            32 kB
    Swap:                  0 kB
    SwapPss:               0 kB
""")


# ── parse_meminfo ─────────────────────────────────────────────────────────────

class TestParseMeminfo(unittest.TestCase):

    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", delete=False)
        self.f.write(MEMINFO)
        self.f.flush()
        self.m = parse_meminfo(self.f.name)

    def tearDown(self):
        os.unlink(self.f.name)

    def test_total(self):
        self.assertEqual(self.m.total_kb, 16384000)

    def test_available(self):
        self.assertEqual(self.m.available_kb, 2048000)

    def test_page_cache_is_cached_plus_buffers(self):
        self.assertEqual(self.m.page_cache_kb, 3072000 + 204800)

    def test_slab_fields(self):
        self.assertEqual(self.m.slab_kb,            512000)
        self.assertEqual(self.m.s_reclaimable_kb,   307200)
        self.assertEqual(self.m.s_unreclaimable_kb, 204800)

    def test_used_derived(self):
        self.assertEqual(self.m.used_kb, 16384000 - 512000)

    def test_actually_used_derived(self):
        self.assertEqual(self.m.actually_used_kb, 16384000 - 2048000)

    def test_swap_used(self):
        self.assertEqual(self.m.swap_used_kb, 8192000 - 7987200)

    def test_missing_file_returns_zeroed_struct(self):
        m = parse_meminfo("/no/such/file")
        self.assertEqual(m.total_kb, 0)


# ── _iter_smaps ───────────────────────────────────────────────────────────────

class TestIterSmaps(unittest.TestCase):

    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", delete=False)
        self.f.write(SMAPS)
        self.f.flush()
        self.mappings = list(_iter_smaps(self.f.name))

    def tearDown(self):
        os.unlink(self.f.name)

    def test_four_mappings_parsed(self):
        self.assertEqual(len(self.mappings), 4)

    def test_file_mapping_classification(self):
        m = self.mappings[0]
        self.assertTrue(m.is_file)
        self.assertFalse(m.is_heap)
        self.assertFalse(m.is_stack)
        self.assertEqual(m.path, "/usr/bin/myapp")
        self.assertEqual(m.library_name, "myapp")

    def test_heap_classification(self):
        m = self.mappings[1]
        self.assertTrue(m.is_heap)
        self.assertEqual(m.rss_kb, 48)
        self.assertEqual(m.swap_kb, 8)

    def test_shared_and_private_properties(self):
        libc = self.mappings[2]
        self.assertEqual(libc.shared_kb,  512)   # shared_clean + shared_dirty
        self.assertEqual(libc.private_kb,   0)

    def test_stack_classification(self):
        m = self.mappings[3]
        self.assertTrue(m.is_stack)
        self.assertEqual(m.rss_kb, 32)

    def test_library_name_from_soname(self):
        self.assertEqual(self.mappings[2].library_name, "libc.so.6")


# ── analyze() heuristics ──────────────────────────────────────────────────────

def _snap(
    total=16 * 1024 * 1024,
    free=8 * 1024 * 1024,
    available=8 * 1024 * 1024,
    cached=2 * 1024 * 1024,
    slab=256 * 1024,
    s_reclaimable=128 * 1024,
    swap_total=0,
    swap_free=0,
    dirty=0,
    processes=None,
):
    m = MemInfo()
    m.total_kb          = total
    m.free_kb           = free
    m.available_kb      = available
    m.cached_kb         = cached
    m.slab_kb           = slab
    m.s_reclaimable_kb  = s_reclaimable
    m.s_unreclaimable_kb = slab - s_reclaimable
    m.swap_total_kb     = swap_total
    m.swap_free_kb      = swap_free
    m.dirty_kb          = dirty
    return MemorySnapshot(meminfo=m, processes=processes or [], slabs=[])


class TestAnalyze(unittest.TestCase):

    def severities(self, snap):
        return {f.severity for f in analyze(snap)}

    def titles(self, snap):
        return [f.title for f in analyze(snap)]

    def test_healthy_system(self):
        self.assertIn(Severity.GOOD, self.severities(_snap()))
        self.assertNotIn(Severity.CRITICAL, self.severities(_snap()))

    def test_critical_below_3pct_available(self):
        # 100 MB available on 16 GB is about 0.6%
        snap = _snap(available=100 * 1024)
        self.assertIn(Severity.CRITICAL, self.severities(snap))

    def test_warning_below_10pct_available(self):
        # 800 MB on 16 GB is 4.9%
        snap = _snap(available=800 * 1024)
        self.assertIn(Severity.WARNING, self.severities(snap))

    def test_page_cache_finding_present(self):
        snap = _snap(cached=4 * 1024 * 1024)
        self.assertTrue(any("cache" in t for t in self.titles(snap)))

    def test_no_swap_finding(self):
        snap = _snap(swap_total=0)
        self.assertTrue(any("swap" in t for t in self.titles(snap)))

    def test_heavy_swap_warning(self):
        snap = _snap(swap_total=8 * 1024 * 1024, swap_free=2 * 1024 * 1024)
        self.assertIn(Severity.WARNING, self.severities(snap))

    def test_rss_inflation_finding(self):
        p1 = ProcessMemory(pid=1, name="a", rss_kb=500*1024, pss_kb=300*1024, shared_kb=200*1024)
        p2 = ProcessMemory(pid=2, name="b", rss_kb=400*1024, pss_kb=250*1024, shared_kb=150*1024)
        snap = _snap(processes=[p1, p2])
        self.assertTrue(any("shared" in t or "rss" in t for t in self.titles(snap)))

    def test_slab_warning_when_mostly_unreclaimable(self):
        # 10% reclaimable -- should be a warning
        snap = _snap(slab=512*1024, s_reclaimable=50*1024)
        self.assertIn(Severity.WARNING, self.severities(snap))

    def test_dirty_pages_warning(self):
        snap = _snap(dirty=600 * 1024)
        self.assertIn(Severity.WARNING, self.severities(snap))

    def test_overall_severity_critical_wins(self):
        snap = _snap(available=50 * 1024)
        report = Report(snap=snap, findings=analyze(snap))
        self.assertEqual(report.overall_severity(), Severity.CRITICAL)

    def test_verdict_good_when_nothing_wrong(self):
        snap = _snap()
        findings = analyze(snap)
        self.assertTrue(any("nothing" in f.title for f in findings))


# ── CLI JSON shape ────────────────────────────────────────────────────────────

class TestJsonOutput(unittest.TestCase):

    def setUp(self):
        from memdetective.cli import _collect, _to_json
        self.data = _to_json(_collect())

    def test_top_level_keys(self):
        for key in ("meminfo", "summary", "processes", "findings"):
            self.assertIn(key, self.data)

    def test_meminfo_keys(self):
        for key in ("total_kb", "free_kb", "available_kb", "page_cache_kb", "slab_kb"):
            self.assertIn(key, self.data["meminfo"])

    def test_finding_severities_are_valid(self):
        valid = {"good", "info", "warning", "critical"}
        for f in self.data["findings"]:
            self.assertIn(f["severity"], valid)

    def test_processes_have_rss_and_pss(self):
        for p in self.data["processes"]:
            self.assertIn("rss_kb", p)
            self.assertIn("pss_kb", p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
