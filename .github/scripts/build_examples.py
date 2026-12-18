#!/usr/bin/env python3
"""Build every example project for one SDK and toolchain.

Boards are discovered from examples/rtos/<board>/makefile: a board belongs to
the SDK whose *_INSTALL_DIR variable its makefile references. Each project
directory (examples/rtos/<board>/<stack>/<example>/<rtos>/<toolchain>/) is
built with its own makefile, in parallel. Directories without a makefile
(some examples ship as CCS .projectspec only) are reported as skipped instead
of failing the build, which the board-level makefiles would do.

Writes a Markdown summary (to $GITHUB_STEP_SUMMARY when set) and exits
non-zero if any project failed. Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import subprocess
import sys
import time
from pathlib import Path

# Variable each SDK's board makefiles use for the SDK location.
SDK_VARS = {
    "cc13xx_cc26xx_sdk": "SIMPLELINK_CC13XX_CC26XX_SDK_INSTALL_DIR",
    "simplelink-lowpower-f3-sdk": "SIMPLELINK_LOWPOWER_F3_SDK_INSTALL_DIR",
}


def discover(root: Path, sdk: str, toolchain: str, boards: list[str] | None):
    var = SDK_VARS[sdk]
    found = []
    for board_mk in sorted(root.glob("*/makefile")):
        board = board_mk.parent.name
        if boards and board not in boards:
            continue
        if var not in board_mk.read_text(errors="replace"):
            continue
        # <board>/<stack>/<example>/<rtos>/<toolchain>
        for proj in sorted(board_mk.parent.glob(f"*/*/*/{toolchain}")):
            if proj.is_dir():
                found.append(proj)
    return found


def alias_msoad_map(proj: Path, makefile: str) -> None:
    """Give TI's multi-step OAD prebuild the map file name it looks for.

    The prebuild (tools/ble/oad/msoad_prebuild.py) runs a test build, then
    reads <build_dir>/<build_dir.parent.name>.map: it assumes CCS's
    <project>/Release/ layout. In the makefile layout the build dir is
    <example>/<rtos>/<toolchain>, so it wants e.g. freertos.map while the
    linker writes $(NAME).map. A relative symlink bridges the two; it
    resolves once the test build has linked.
    """
    if "ti_ble_oad_prebuild.cfg" not in makefile:
        return
    name = next((l.split("=", 1)[1].strip() for l in makefile.splitlines()
                 if l.replace(" ", "").startswith("NAME=")), None)
    alias = proj / f"{proj.parent.name}.map"
    if name and alias.name != f"{name}.map" and not alias.exists() and not alias.is_symlink():
        alias.symlink_to(f"{name}.map")


def build(proj: Path, make_args: list[str], log_dir: Path) -> dict:
    parts = proj.parts
    board, example, rtos = parts[-5], parts[-3], parts[-2]
    result = {"board": board, "example": example, "rtos": rtos, "path": proj.as_posix()}
    if not (proj / "makefile").is_file():
        return {**result, "status": "skipped", "secs": 0.0, "log": None}
    alias_msoad_map(proj, (proj / "makefile").read_text(errors="replace"))
    log = log_dir / f"{board}__{example}__{rtos}.log"
    start = time.monotonic()
    with log.open("w") as fh:
        rc = subprocess.call(["make", "-C", str(proj), *make_args], stdout=fh, stderr=subprocess.STDOUT)
    status = "ok" if rc == 0 and any(proj.glob("*.out")) else "failed"
    return {**result, "status": status, "secs": time.monotonic() - start, "log": str(log)}


def tail(path: str, n: int = 40) -> str:
    lines = Path(path).read_text(errors="replace").splitlines()
    return "\n".join(lines[-n:])


def summarize(results: list[dict], sdk: str, toolchain: str) -> str:
    boards: dict[str, dict] = {}
    for r in results:
        b = boards.setdefault(r["board"], {"ok": 0, "failed": 0, "skipped": 0})
        b[r["status"]] += 1
    tot = {k: sum(b[k] for b in boards.values()) for k in ("ok", "failed", "skipped")}

    icon = lambda b: "❌" if b["failed"] else "✅"
    out = [
        f"## Example builds: `{sdk}` / `{toolchain}`",
        "",
        f"**{tot['ok']} built**, **{tot['failed']} failed**, {tot['skipped']} skipped "
        f"(no makefile) across {len(boards)} boards.",
        "",
        "| | Board | Built | Failed | Skipped |",
        "|---|---|---:|---:|---:|",
    ]
    for name, b in boards.items():
        out.append(f"| {icon(b)} | {name} | {b['ok']} | {b['failed']} | {b['skipped']} |")

    failed = [r for r in results if r["status"] == "failed"]
    if failed:
        out += ["", "### Failed projects", ""]
        for r in failed:
            out += [
                f"<details><summary><code>{r['path']}</code></summary>",
                "",
                "```",
                tail(r["log"]),
                "```",
                "</details>",
            ]
    skipped = [r for r in results if r["status"] == "skipped"]
    if skipped:
        out += ["", "### Skipped (no makefile in the project directory)", ""]
        out += [f"- `{r['path']}`" for r in skipped]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sdk", required=True, choices=sorted(SDK_VARS))
    ap.add_argument("--toolchain", required=True, help="project directory name, e.g. ticlang")
    ap.add_argument("--root", default="examples/rtos")
    ap.add_argument("--boards", nargs="*", help="limit to these boards (default: all for the SDK)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2, help="projects built in parallel")
    ap.add_argument("--log-dir", default="build-logs")
    ap.add_argument("make_args", nargs=argparse.REMAINDER, help="after --: extra make arguments")
    args = ap.parse_args(argv)
    make_args = [a for a in args.make_args if a != "--"]

    projects = discover(Path(args.root), args.sdk, args.toolchain, args.boards)
    if not projects:
        print(f"error: no {args.toolchain} projects found for {args.sdk} under {args.root}", file=sys.stderr)
        return 1
    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    print(f"Building {len(projects)} project(s) with {args.jobs} parallel job(s)", flush=True)
    results = []
    with cf.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(build, p, make_args, log_dir) for p in projects]
        for fut in cf.as_completed(futures):
            r = fut.result()
            results.append(r)
            mark = {"ok": "ok     ", "failed": "FAILED ", "skipped": "skipped"}[r["status"]]
            print(f"[{len(results):3}/{len(projects)}] {mark} {r['path']} ({r['secs']:.0f}s)", flush=True)
    results.sort(key=lambda r: r["path"])

    summary = summarize(results, args.sdk, args.toolchain)
    print("\n" + summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(summary)
    for r in results:
        if r["status"] == "failed":
            print(f"::error title=Build failed::{r['path']}")
    return 1 if any(r["status"] == "failed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
