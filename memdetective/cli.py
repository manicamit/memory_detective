"""
Entry point. Collects data, runs analysis, renders output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .analyze import MemorySnapshot, Report, Severity, analyze
from .proc import iter_processes, parse_meminfo, parse_process, parse_slabinfo
from .render import render


def _collect(pid: int | None = None) -> Report:
    meminfo   = parse_meminfo()
    processes = [parse_process(pid)] if pid is not None else list(iter_processes())
    processes = [p for p in processes if p is not None]
    slabs     = parse_slabinfo()
    snap      = MemorySnapshot(meminfo=meminfo, processes=processes, slabs=slabs)
    return Report(snap=snap, findings=analyze(snap))


def _to_json(report: Report) -> dict:
    m = report.snap.meminfo
    return {
        "meminfo": {
            "total_kb":              m.total_kb,
            "free_kb":               m.free_kb,
            "available_kb":          m.available_kb,
            "used_kb":               m.used_kb,
            "actually_used_kb":      m.actually_used_kb,
            "page_cache_kb":         m.page_cache_kb,
            "slab_kb":               m.slab_kb,
            "slab_reclaimable_kb":   m.s_reclaimable_kb,
            "slab_unreclaimable_kb": m.s_unreclaimable_kb,
            "anon_pages_kb":         m.anon_pages_kb,
            "swap_total_kb":         m.swap_total_kb,
            "swap_used_kb":          m.swap_used_kb,
            "dirty_kb":              m.dirty_kb,
            "hugepages_kb":          m.hugepages_kb,
        },
        "summary": {
            "total_rss_kb":     report.snap.total_rss_kb,
            "total_pss_kb":     report.snap.total_pss_kb,
            "rss_inflation_kb": report.snap.rss_inflation_kb,
            "severity":         report.overall_severity().value,
        },
        "processes": [
            {
                "pid":             p.pid,
                "name":            p.name,
                "cmdline":         p.cmdline,
                "rss_kb":          p.rss_kb,
                "pss_kb":          p.pss_kb,
                "shared_kb":       p.shared_kb,
                "private_kb":      p.private_kb,
                "heap_kb":         p.heap_kb,
                "stack_kb":        p.stack_kb,
                "mapped_files_kb": p.mapped_files_kb,
                "anon_kb":         p.anon_kb,
                "swap_kb":         p.swap_kb,
                "top_libs": sorted(p.lib_rss.items(), key=lambda x: -x[1])[:5],
            }
            for p in report.snap.processes_by_rss[:report.top_n]
        ],
        "findings": [
            {
                "severity": f.severity.value,
                "title":    f.title,
                "detail":   f.detail,
                "metric":   f.metric,
            }
            for f in report.findings
        ],
    }


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="memory-detective",
        description="Explain why your Linux RAM is full.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  memory-detective
  memory-detective --watch
  memory-detective --watch -i 5
  memory-detective --pid 1234
  memory-detective --top 20
  memory-detective --json
  memory-detective --json | jq '.findings[].title'
        """,
    )
    p.add_argument("--version",  action="version", version=f"memory-detective {__version__}")
    p.add_argument("--json",     action="store_true", help="output JSON")
    p.add_argument("--plain",    action="store_true", help="plain ANSI, skip rich")
    p.add_argument("--watch",    action="store_true", help="refresh continuously")
    p.add_argument("--interval", "-i", type=float, default=2.0, metavar="SECS")
    p.add_argument("--pid",      type=int, metavar="PID", help="analyse one process")
    p.add_argument("--top",      type=int, default=10,    metavar="N",
                   help="number of processes to show (default 10)")
    args = p.parse_args(argv)

    if not os.path.exists("/proc/meminfo"):
        print("error: /proc/meminfo not found -- this tool only works on Linux", file=sys.stderr)
        sys.exit(1)

    def once() -> None:
        report = _collect(pid=args.pid)
        report.top_n = args.top
        if args.json:
            print(json.dumps(_to_json(report), indent=2))
        else:
            render(report, plain=args.plain)

    if args.watch:
        try:
            while True:
                print("\033[2J\033[H", end="", flush=True)
                once()
                print(f"  \033[2m[refresh every {args.interval}s -- Ctrl-C to quit]\033[0m\n")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print()
    else:
        once()


if __name__ == "__main__":
    main()
