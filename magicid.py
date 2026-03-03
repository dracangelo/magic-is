#!/usr/bin/env python3
"""
magicid — File type identification via magic numbers.

Usage:
  python magicid.py <file_or_directory> [options]

Options:
  -r, --recursive     Scan directories recursively (default: True)
  -j, --json          Output results as JSON
  -s, --suspicious    Only show suspicious/mismatched files
  -v, --verbose       Show all matches and raw bytes
  --no-color          Disable colored output
"""

import sys
import json
import argparse
import os
from pathlib import Path

# ── Optional color support ───────────────────────────────────────────────────
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = ''
    class Style:
        BRIGHT = RESET_ALL = DIM = ''

from fileident import identify_file, scan_directory, FileResult


# ── Formatting Helpers ───────────────────────────────────────────────────────

def human_size(n: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def hex_str(b: bytes) -> str:
    return ' '.join(f'{x:02X}' for x in b)


def entropy_bar(e: float) -> str:
    filled = int(e / 8 * 10)
    bar = '█' * filled + '░' * (10 - filled)
    color = Fore.GREEN if e < 6 else Fore.YELLOW if e < 7.2 else Fore.RED
    return f"{color}{bar}{Style.RESET_ALL} {e:.2f}"


def status_badge(result: FileResult, use_color: bool) -> str:
    status = result.status
    if not use_color:
        return f"[{status}]"
    colors = {
        "OK":       Fore.GREEN + Style.BRIGHT,
        "MISMATCH": Fore.RED + Style.BRIGHT,
        "UNKNOWN":  Fore.YELLOW + Style.BRIGHT,
    }
    c = colors.get(status, Fore.WHITE)
    return f"{c}[{status}]{Style.RESET_ALL}"


def flag_string(flags: list[str], use_color: bool) -> str:
    if not flags:
        return ''
    labels = {
        "EXTENSION_MISMATCH":           ("⚠ Extension Mismatch",     Fore.RED),
        "HIGH_ENTROPY":                 ("⚠ High Entropy",            Fore.YELLOW),
        "EXECUTABLE_DISGUISED_AS_MEDIA":("🚨 Executable as Media",    Fore.RED + Style.BRIGHT),
        "POSSIBLE_POLYGLOT":            ("⚠ Possible Polyglot",       Fore.MAGENTA),
        "PERMISSION_DENIED":            ("✗ Permission Denied",        Fore.YELLOW),
    }
    parts = []
    for f in flags:
        label, color = labels.get(f, (f, Fore.WHITE))
        parts.append(f"{color}{label}{Style.RESET_ALL}" if use_color else label)
    return '  '.join(parts)


# ── Single File Report ───────────────────────────────────────────────────────

def print_result(result: FileResult, use_color: bool, verbose: bool):
    name = Path(result.path).name
    badge = status_badge(result, use_color)

    c_dim = Style.DIM if use_color else ''
    c_reset = Style.RESET_ALL if use_color else ''
    c_cyan = Fore.CYAN if use_color else ''
    c_white = Style.BRIGHT if use_color else ''

    print(f"\n{c_white}{name}{c_reset}  {badge}  {c_dim}{human_size(result.size)}{c_reset}")
    print(f"  {'Claimed ext:':<16} .{result.claimed_extension or '(none)'}")
    print(f"  {'Identified as:':<16} {c_cyan}{result.identified_type}{c_reset}")
    print(f"  {'Entropy:':<16} {entropy_bar(result.entropy)}")

    if result.flags:
        print(f"  {'Flags:':<16} {flag_string(result.flags, use_color)}")

    if verbose and result.matches:
        print(f"  {'All matches:':<16}")
        for m in result.matches:
            exts = ', '.join(m.known_extensions)
            print(f"    offset={m.offset:#06x}  {hex_str(m.matched_bytes):<32}  {m.description} [{exts}]")


# ── Summary Table ────────────────────────────────────────────────────────────

def print_summary(results: list[FileResult], use_color: bool):
    total = len(results)
    ok = sum(1 for r in results if r.status == "OK")
    mismatches = sum(1 for r in results if r.is_mismatch)
    unknown = sum(1 for r in results if r.status == "UNKNOWN")
    suspicious = sum(1 for r in results if r.is_suspicious)

    c = Fore.CYAN if use_color else ''
    r = Fore.RED if use_color else ''
    g = Fore.GREEN if use_color else ''
    y = Fore.YELLOW if use_color else ''
    reset = Style.RESET_ALL if use_color else ''

    print(f"\n{'─'*50}")
    print(f"  Scanned:      {c}{total}{reset} files")
    print(f"  Clean:        {g}{ok}{reset}")
    print(f"  Mismatches:   {r}{mismatches}{reset}")
    print(f"  Unknown type: {y}{unknown}{reset}")
    print(f"  Flagged:      {r if suspicious else g}{suspicious}{reset}")
    print(f"{'─'*50}\n")


# ── JSON Output ──────────────────────────────────────────────────────────────

def results_to_json(results: list[FileResult]) -> str:
    out = []
    for r in results:
        out.append({
            "path": r.path,
            "size": r.size,
            "claimed_extension": r.claimed_extension,
            "identified_type": r.identified_type,
            "status": r.status,
            "entropy": r.entropy,
            "flags": r.flags,
            "matches": [
                {
                    "description": m.description,
                    "known_extensions": m.known_extensions,
                    "offset": m.offset,
                    "magic_bytes": hex_str(m.matched_bytes),
                }
                for m in r.matches
            ],
        })
    return json.dumps(out, indent=2)


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog='magicid',
        description='File type identification via magic numbers',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument('target', help='File or directory to scan')
    parser.add_argument('-r', '--recursive', action='store_true', default=True,
                        help='Scan directories recursively')
    parser.add_argument('-j', '--json', action='store_true',
                        help='Output as JSON')
    parser.add_argument('-s', '--suspicious', action='store_true',
                        help='Only show suspicious/flagged files')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show all magic matches and raw bytes')
    parser.add_argument('--no-color', action='store_true',
                        help='Disable colored output')
    args = parser.parse_args()

    use_color = HAS_COLOR and not args.no_color
    target = Path(args.target)

    if not target.exists():
        print(f"Error: '{target}' not found.", file=sys.stderr)
        sys.exit(1)

    # ── Banner ───────────────────────────────────────────────────────────
    if not args.json:
        c = Fore.CYAN + Style.BRIGHT if use_color else ''
        reset = Style.RESET_ALL if use_color else ''
        print(f"""
{c}  ███╗   ███╗ █████╗  ██████╗ ██╗ ██████╗    ██╗██████╗ {reset}
{c}  ████╗ ████║██╔══██╗██╔════╝ ██║██╔════╝    ██║██╔══██╗{reset}
{c}  ██╔████╔██║███████║██║  ███╗██║██║         ██║██║  ██║{reset}
{c}  ██║╚██╔╝██║██╔══██║██║   ██║██║██║         ██║██║  ██║{reset}
{c}  ██║ ╚═╝ ██║██║  ██║╚██████╔╝██║╚██████╗    ██║██████╔╝{reset}
{c}  ╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝ ╚═════╝    ╚═╝╚═════╝ {reset}
  File Type Identification via Magic Numbers
""")

    # ── Scan ─────────────────────────────────────────────────────────────
    if target.is_file():
        results = [identify_file(str(target))]
    else:
        results = scan_directory(str(target), recursive=args.recursive)

    # ── Filter ───────────────────────────────────────────────────────────
    if args.suspicious:
        results = [r for r in results if r.is_suspicious]

    # ── Output ───────────────────────────────────────────────────────────
    if args.json:
        print(results_to_json(results))
    else:
        for r in results:
            print_result(r, use_color, args.verbose)
        if len(results) > 1:
            print_summary(results, use_color)


if __name__ == '__main__':
    main()
