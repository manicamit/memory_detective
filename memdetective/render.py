"""
Terminal output. Uses rich if it's installed, plain ANSI otherwise.
Same layout either way:
  - header line with totals
  - stacked bar: processes / page cache / slab / free
  - process table: RSS, PSS, shared, private, swap
  - findings with explanation text
"""

from __future__ import annotations

import os
import sys
from typing import List

from .analyze import Finding, MemorySnapshot, Report, Severity
from .proc import ProcessMemory

try:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text
    from rich import box
    _RICH = True
except ImportError:
    _RICH = False


BAR_WIDTH = 50

_RESET = "\033[0m"
_BOLD  = "\033[1m"
_DIM   = "\033[2m"
_GREEN = "\033[92m"
_AMBER = "\033[93m"
_RED   = "\033[91m"
_CYAN  = "\033[96m"
_BLUE  = "\033[34m"
_MAG   = "\033[35m"

_SEV_ANSI = {
    Severity.GOOD:     "\033[92m",
    Severity.INFO:     "\033[96m",
    Severity.WARNING:  "\033[93m",
    Severity.CRITICAL: "\033[91m",
}

_SEV_RICH = {
    Severity.GOOD:     "bright_green",
    Severity.INFO:     "cyan",
    Severity.WARNING:  "yellow",
    Severity.CRITICAL: "bold red",
}

_SEV_ICON = {
    Severity.GOOD:     "+",
    Severity.INFO:     "i",
    Severity.WARNING:  "!",
    Severity.CRITICAL: "X",
}


def _fmt(kb: int) -> str:
    mb = kb / 1024
    if mb >= 1024:
        return f"{mb / 1024:.2f} GB"
    if mb >= 100:
        return f"{mb:.0f} MB"
    return f"{mb:.1f} MB"


def _pct(part: int, whole: int) -> float:
    return (part / whole * 100) if whole else 0.0


def _term_width() -> int:
    try:
        return min(os.get_terminal_size(0).columns, 100)
    except OSError:
        return 80


# ── Plain ANSI ────────────────────────────────────────────────────────────────

def _block_bar(fracs: list) -> str:
    # fracs: list of (fraction, ansi_color, fill_char)
    out = []
    used = 0
    for i, (frac, color, fill) in enumerate(fracs):
        n = round(frac * BAR_WIDTH)
        if i == len(fracs) - 1:
            n = BAR_WIDTH - used
        out.append(f"{color}{fill * n}{_RESET}")
        used += n
    return "".join(out)


def render_plain(report: Report, file=None) -> None:
    out = file or sys.stdout
    m   = report.snap.meminfo
    total = m.total_kb
    w = _term_width()
    rule = "─" * w

    def ln(*a, **kw):
        print(*a, file=out, **kw)

    avail_pct   = _pct(m.available_kb, total)
    avail_color = _RED if avail_pct < 5 else _AMBER if avail_pct < 15 else _GREEN

    ln()
    ln(f"{_BOLD}{'━' * w}{_RESET}")
    ln(f"{_BOLD}  MEMORY DETECTIVE{_RESET}  --  "
       f"{_fmt(total)} total  |  "
       f"{_fmt(m.used_kb)} apparent  |  "
       f"{avail_color}{_fmt(m.available_kb)} available{_RESET} ({avail_pct:.1f}%)")
    ln(f"{_BOLD}{'━' * w}{_RESET}")

    # stacked bar
    ln()
    ln(f"  {_BOLD}WHERE YOUR RAM WENT{_RESET}")
    ln(f"  {rule}")

    proc_kb  = max(0, m.actually_used_kb - m.page_cache_kb - m.slab_kb)
    segments = [
        (proc_kb,          "processes  ",  _GREEN, "█"),
        (m.page_cache_kb,  "page cache ",  _BLUE,  "█"),
        (m.slab_kb,        "kernel slab",  _MAG,   "█"),
        (m.available_kb,   "free       ",  _DIM,   "░"),
    ]
    for kb, label, color, fill in segments:
        p = _pct(kb, total)
        n = round(p / 100 * BAR_WIDTH)
        bar = f"{color}{fill * n}{'░' * (BAR_WIDTH - n)}{_RESET}"
        ln(f"  [{bar}]  {color}{label}{_RESET}  {_fmt(kb):>8}  {_DIM}{p:4.1f}%{_RESET}")

    ln()

    # process table
    ln(f"  {_BOLD}TOP PROCESSES{_RESET}")
    ln(f"  {rule}")
    ln(f"  {_DIM}     {'NAME':<20} {'RSS':>9} {'PSS':>9} {'SHARED':>9} {'PRIVATE':>9} {'SWAP':>7}{_RESET}")

    for i, p in enumerate(report.top_processes, 1):
        rc = _RED if p.rss_kb > 1024*1024 else _AMBER if p.rss_kb > 256*1024 else _GREEN
        shared_pct = _pct(p.shared_kb, p.rss_kb)
        shared_s = f"{_CYAN}{_fmt(p.shared_kb)}{_RESET}" if shared_pct > 20 else _fmt(p.shared_kb)
        swap_s   = f"{_RED}{_fmt(p.swap_kb)}{_RESET}" if p.swap_kb > 0 else f"{_DIM}--{_RESET}"

        ln(f"  {_DIM}{i:>3}.{_RESET} "
           f"{rc}{p.name:<20}{_RESET}"
           f":{_DIM}{p.pid:<6}{_RESET}"
           f" {rc}{_fmt(p.rss_kb):>9}{_RESET}"
           f" {_fmt(p.pss_kb):>9}"
           f" {shared_s:>9}"
           f" {_fmt(p.private_kb):>9}"
           f" {swap_s:>7}")

    ln()

    # findings
    ln(f"  {_BOLD}FINDINGS{_RESET}")
    ln(f"  {rule}")

    for finding in report.findings:
        color = _SEV_ANSI[finding.severity]
        icon  = _SEV_ICON[finding.severity]
        ln(f"  {color}{icon}  {_BOLD}{finding.title}{_RESET}")

        words  = finding.detail.split()
        line   = []
        max_w  = w - 6
        for word in words:
            if sum(len(x) + 1 for x in line) + len(word) > max_w:
                ln(f"     {_DIM}{' '.join(line)}{_RESET}")
                line = [word]
            else:
                line.append(word)
        if line:
            ln(f"     {_DIM}{' '.join(line)}{_RESET}")
        ln()

    ln(f"{'━' * w}")
    ln()


# ── Rich ──────────────────────────────────────────────────────────────────────

def render_rich(report: Report, file=None) -> None:
    console = Console(file=file or sys.stdout, highlight=False)
    m = report.snap.meminfo
    total = m.total_kb

    avail_pct   = _pct(m.available_kb, total)
    avail_color = "red" if avail_pct < 5 else "yellow" if avail_pct < 15 else "green"

    header = (
        f"[bold]MEMORY DETECTIVE[/]  --  "
        f"[dim]{_fmt(total)} total[/]  |  "
        f"[dim]{_fmt(m.used_kb)} apparent[/]  |  "
        f"[bold {avail_color}]{_fmt(m.available_kb)} available[/]  [dim]({avail_pct:.1f}%)[/]"
    )
    console.print()
    console.rule(header)
    console.print()

    console.print("  [bold]WHERE YOUR RAM WENT[/]")
    console.rule(style="dim")

    proc_kb  = max(0, m.actually_used_kb - m.page_cache_kb - m.slab_kb)
    segments = [
        (proc_kb,         "processes  ", "green"),
        (m.page_cache_kb, "page cache ", "blue"),
        (m.slab_kb,       "kernel slab", "magenta"),
        (m.available_kb,  "free       ", "grey50"),
    ]
    for kb, label, color in segments:
        p = _pct(kb, total)
        n = round(p / 100 * BAR_WIDTH)
        t = Text()
        t.append("[")
        t.append("█" * n, style=color)
        t.append("░" * (BAR_WIDTH - n), style="grey27")
        t.append("]")
        t.append(f"  {label}", style=color)
        t.append(f"  {_fmt(kb):>8}", style=f"bold {color}")
        t.append(f"  {p:4.1f}%", style="dim")
        console.print("  ", t)

    console.print()
    console.print("  [bold]TOP PROCESSES[/]  [dim](RSS = kernel-reported, PSS = proportional / true cost)[/]")
    console.rule(style="dim")

    tbl = Table(box=box.SIMPLE, padding=(0, 1), header_style="dim", border_style="dim")
    tbl.add_column("#",       justify="right", style="dim", width=3)
    tbl.add_column("NAME",    justify="left",  min_width=20)
    tbl.add_column("RSS",     justify="right", min_width=9)
    tbl.add_column("PSS",     justify="right", min_width=9, style="dim")
    tbl.add_column("SHARED",  justify="right", min_width=9)
    tbl.add_column("PRIVATE", justify="right", min_width=9, style="dim")
    tbl.add_column("SWAP",    justify="right", min_width=7)

    for i, p in enumerate(report.top_processes, 1):
        rc = "red" if p.rss_kb > 1024*1024 else "yellow" if p.rss_kb > 256*1024 else "green"
        shared_pct = _pct(p.shared_kb, p.rss_kb)
        shared_s = f"[cyan]{_fmt(p.shared_kb)}[/]" if shared_pct > 20 else f"[dim]{_fmt(p.shared_kb)}[/]"
        swap_s   = f"[red]{_fmt(p.swap_kb)}[/]"    if p.swap_kb > 0  else "[dim]--[/]"

        tbl.add_row(
            str(i),
            f"[{rc}]{p.name}[/] [dim]:{p.pid}[/]",
            f"[{rc}]{_fmt(p.rss_kb)}[/]",
            _fmt(p.pss_kb),
            shared_s,
            _fmt(p.private_kb),
            swap_s,
        )

    console.print(tbl)
    console.print()

    console.print("  [bold]FINDINGS[/]")
    console.rule(style="dim")

    for finding in report.findings:
        color = _SEV_RICH[finding.severity]
        icon  = _SEV_ICON[finding.severity]
        console.print(f"  [{color}]{icon}  [bold]{finding.title}[/bold][/]")
        console.print(f"     [dim]{finding.detail}[/]\n")

    console.rule(style="dim")
    console.print()


# ── Public ────────────────────────────────────────────────────────────────────

def render(report: Report, plain: bool = False, file=None) -> None:
    if plain or not _RICH:
        render_plain(report, file=file)
    else:
        render_rich(report, file=file)
