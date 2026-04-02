#!/usr/bin/env python3
import argparse
import datetime as dt
import pathlib
import re
import sys
from collections import defaultdict


def iter_c_files(root: pathlib.Path):
    for p in sorted(root.rglob("*.c")):
        yield p


def rel(path: pathlib.Path, base: pathlib.Path) -> str:
    return str(path.relative_to(base))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Linux introcore EPT optimization family coverage."
    )
    parser.add_argument(
        "--write",
        dest="write_path",
        default="",
        help="Write markdown report to this path (default: stdout only).",
    )
    args = parser.parse_args()

    script_dir = pathlib.Path(__file__).resolve().parent
    repo_root = script_dir.parent.parent
    linux_root = repo_root / "introcore" / "src" / "guests" / "linux"

    if not linux_root.exists():
        print(f"[audit] missing path: {linux_root}", file=sys.stderr)
        return 1

    rx_family_define = re.compile(r"#define\s+([A-Z0-9_]*EPT_OPT_FAMILY[A-Z0-9_]*)\s+(\d+)U?")
    rx_family_enum = re.compile(r"\b([A-Z0-9_]*EPT_OPT_FAMILY[A-Z0-9_]*)\s*=\s*(\d+)U?")
    rx_eptopt_obj = re.compile(r"\bIntHookObjectHookRegionEptOpt\s*\(")
    rx_eptopt_gpa = re.compile(r"\bIntHookGpaSetHookEptOpt\s*\(")
    rx_open = re.compile(r"\bIntLixEptOptRequestOpenBestEffort\s*\(")
    rx_obj_direct = re.compile(r"\bIntHookObjectHookRegion\s*\(")
    rx_gpa_direct = re.compile(r"\bIntHookGpaSetHook\s*\(")

    family_defs = []
    covered_calls = []
    uncovered_calls = []
    covered_by_file = defaultdict(int)

    for path in iter_c_files(linux_root):
        text = path.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            for m in rx_family_define.finditer(line):
                family_defs.append((rel(path, repo_root), idx, m.group(1), m.group(2)))
            for m in rx_family_enum.finditer(line):
                family_defs.append((rel(path, repo_root), idx, m.group(1), m.group(2)))

            if rx_eptopt_obj.search(line) or rx_eptopt_gpa.search(line) or rx_open.search(line):
                covered_calls.append((rel(path, repo_root), idx, line.strip()))
                covered_by_file[rel(path, repo_root)] += 1

            # Ignore textual log mentions.
            if '"' in line:
                continue
            if rx_obj_direct.search(line) or rx_gpa_direct.search(line):
                uncovered_calls.append((rel(path, repo_root), idx, line.strip()))

    family_defs.sort()
    covered_calls.sort()
    uncovered_calls.sort()

    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = []
    out.append("# EPT Family Coverage Audit (Linux introcore)")
    out.append("")
    out.append(f"- Generated at: `{now}`")
    out.append(f"- Scope: `{rel(linux_root, repo_root)}`")
    out.append(f"- Covered callsites: `{len(covered_calls)}`")
    out.append(f"- Uncovered direct callsites: `{len(uncovered_calls)}`")
    out.append("")

    out.append("## Covered files (EptOpt call usage)")
    out.append("")
    if covered_by_file:
        for k in sorted(covered_by_file):
            out.append(f"- `{k}`: {covered_by_file[k]}")
    else:
        out.append("- none")
    out.append("")

    out.append("## Family definitions found in Linux sources")
    out.append("")
    if family_defs:
        for f, line, name, value in family_defs:
            out.append(f"- `{f}:{line}`: `{name}={value}`")
    else:
        out.append("- none")
    out.append("")

    out.append("## Uncovered direct callsites")
    out.append("")
    if uncovered_calls:
        for f, line, code in uncovered_calls:
            out.append(f"- `{f}:{line}`: `{code}`")
    else:
        out.append("- none")
    out.append("")

    markdown = "\n".join(out)
    print(markdown)

    if args.write_path:
        out_path = pathlib.Path(args.write_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown + "\n", encoding="utf-8")
        print(f"\n[audit] wrote report to: {out_path}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
