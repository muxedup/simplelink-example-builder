#!/usr/bin/env python3
"""Memory usage report for the ble5stack examples.

Parses TI linker (tiarmclang) .map files and produces a static website that
lists each example with a breakdown of flash and SRAM usage.

  collect  Parse the .map files under one or more directories and write a JSON
           summary (one per CI matrix job).
  site     Merge JSON summaries into one build's static site: board cards,
           example cards per board, and a page per example.
  index    List all builds under a directory (builds.html) and make the newest
           one the landing page (index.html).

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

# --------------------------------------------------------------------------
# Map file parsing
# --------------------------------------------------------------------------

HEX = r"[0-9a-fA-F]{8}"

# "  FLASH                 00000000   00056000  00022f02  000330fe  R  X"
RE_REGION = re.compile(rf"^\s+(\S+)\s+({HEX})\s+({HEX})\s+({HEX})\s+({HEX})\s+(.*)$")
# Segment allocation map member line (an output section):
# "  00000040    00000040    0001c40c   0001c40c    r-x .text"
RE_SEGMENT_MEMBER = re.compile(
    rf"^\s{{2}}({HEX})\s+({HEX})\s+({HEX})\s+({HEX})\s+([rwx-]{{3}})\s+(\S+)\s*$"
)
# Input section that is a task stack, e.g. "(.common:spTaskStack)".
RE_STACK_INPUT = re.compile(
    rf"^\s+({HEX})\s+({HEX})\s+.*\((?:\.common:|\.bss\.|\.data\.)(\w*[Ss]tack)\)\s*$"
)
RE_SYMBOL = re.compile(rf"^({HEX})\s+(\S+)\s*$")
# Smaller "*Stack" symbols are pointers/handles to stacks, not stacks.
MIN_STACK_BYTES = 64
# Statically allocated RTOS heap array (FreeRTOS heap_4: ucHeap in .bss).
RE_RTOS_HEAP_INPUT = re.compile(
    rf"^\s+({HEX})\s+({HEX})\s+.*\((?:\.common:|\.bss\.)(ucHeap)\)\s*$"
)
# Regions that are flash even when marked writable (CC13x4/CC26x4 CCFG is "RW").
FLASH_REGION_HINTS = ("FLASH", "CCFG", "NVS")


def is_ram_region(region: dict) -> bool:
    name = region["name"].upper()
    return "W" in region["attr"] and not any(h in name for h in FLASH_REGION_HINTS)

FLASH_CATEGORIES = [
    ("code", "Code"),
    ("const", "Constant data"),
    ("init", "Init data (.cinit)"),
    ("vectors", "Vector table"),
    ("nv", "NV storage"),
    ("header", "Image header"),
    ("ccfg", "CCFG"),
    ("other", "Other"),
]
RAM_CATEGORIES = [
    ("data", ".data"),
    ("bss", ".bss"),
    ("task_stacks", "Task stacks"),
    ("system_stack", "System stack"),
    ("heap", "Heap"),
    ("rtos_heap", "RTOS heap (FreeRTOS)"),
    ("vectors", "RAM vectors"),
    ("dma", "DMA tables"),
    ("other", "Other"),
]


def classify_flash(name: str, attrs: str) -> str:
    n = name.lower()
    if n.startswith((".text", ".emb_text", ".ti.ramfunc")):
        return "code"
    if n.startswith((".resetvecs", ".intvecs", ".vecs")):
        return "vectors"
    if n.startswith((".rodata", ".const", ".switch", ".log_data", ".args")):
        return "const"
    if n.startswith((".cinit", ".pinit", ".binit", ".init_array", ".ovly")):
        return "init"
    if n.startswith(".ccfg"):
        return "ccfg"
    if n.startswith((".image_header", "entry")):
        return "header"
    if n.startswith(".ti.bound:flashbuf") or "w" in attrs:
        return "nv"
    return "other"


def classify_ram(name: str) -> str:
    n = name.lower()
    if n.startswith(".data"):
        return "data"
    if n.startswith(".bss"):
        return "bss"
    if n.startswith(".stack"):
        return "system_stack"
    if n.startswith(".sysmem"):
        return "heap"
    if n.startswith((".ramvecs", ".vtable", "vtable")):
        return "vectors"
    if n.startswith(".ti.bound:dma"):
        return "dma"
    return "other"


def parse_map(path: Path) -> dict:
    lines = path.read_text(errors="replace").splitlines()

    regions: list[dict] = []
    sections: list[dict] = []
    stacks: dict[int, dict] = {}
    rtos_heaps: dict[int, dict] = {}
    symbols: dict[str, int] = {}

    state = None
    for line in lines:
        if line.startswith("MEMORY CONFIGURATION"):
            state = "memory"
            continue
        if line.startswith("SEGMENT ALLOCATION MAP"):
            state = "segments"
            continue
        if line.startswith("SECTION ALLOCATION MAP"):
            state = "sections"
            continue
        if line.startswith("GLOBAL SYMBOLS"):
            state = "symbols"
            continue
        if line.startswith(("MODULE SUMMARY", "LINKER GENERATED", "FAR CALL")):
            state = None if state != "symbols" else state
            continue

        if state == "memory":
            m = RE_REGION.match(line)
            if m:
                name, origin, length, used, _unused, rest = m.groups()
                # "R  X" / "RW X" followed by an optional hex fill value.
                attr = " ".join(tok for tok in rest.split() if set(tok) <= set("RWXI"))
                regions.append(
                    {
                        "name": name,
                        "origin": int(origin, 16),
                        "length": int(length, 16),
                        "linker_used": int(used, 16),
                        "attr": attr,
                    }
                )
        elif state == "segments":
            m = RE_SEGMENT_MEMBER.match(line)
            if m:
                run, _load, length, _init, attrs, name = m.groups()
                sections.append(
                    {
                        "name": name,
                        "addr": int(run, 16),
                        "size": int(length, 16),
                        "attrs": attrs,
                    }
                )
        elif state == "sections":
            m = RE_RTOS_HEAP_INPUT.match(line)
            if m:
                addr, size, name = m.groups()
                rtos_heaps[int(addr, 16)] = {"name": name, "addr": int(addr, 16), "size": int(size, 16)}
                continue
            m = RE_STACK_INPUT.match(line)
            if m:
                addr, size, name = m.groups()
                if "heap" not in name.lower() and int(size, 16) >= MIN_STACK_BYTES:
                    stacks[int(addr, 16)] = {"name": name, "addr": int(addr, 16), "size": int(size, 16)}
        elif state == "symbols":
            m = RE_SYMBOL.match(line)
            if m:
                symbols.setdefault(m.group(2), int(m.group(1), 16))

    if not regions or not sections:
        raise ValueError("not a TI linker map file (no MEMORY CONFIGURATION / SEGMENT ALLOCATION MAP)")

    return summarize(regions, sections, list(stacks.values()), list(rtos_heaps.values()), symbols)


def region_for(regions: list[dict], addr: int) -> dict | None:
    for r in regions:
        if r["origin"] <= addr < r["origin"] + r["length"]:
            return r
    return None


def summarize(regions, sections, stacks, rtos_heaps, symbols) -> dict:
    flash = {k: 0 for k, _ in FLASH_CATEGORIES}
    ram = {k: 0 for k, _ in RAM_CATEGORIES}
    flash_sections, ram_sections = [], []

    for s in sections:
        r = region_for(regions, s["addr"])
        if r is None:
            continue
        s["region"] = r["name"]
        if is_ram_region(r):
            cat = classify_ram(s["name"])
            ram[cat] += s["size"]
            ram_sections.append({**s, "category": cat})
        else:
            cat = classify_flash(s["name"], s["attrs"])
            flash[cat] += s["size"]
            flash_sections.append({**s, "category": cat})

    # Task stacks are statically allocated inside .bss/.data; carve them out.
    task_stacks = []
    for st in sorted(stacks, key=lambda x: x["addr"]):
        owner = next(
            (s for s in ram_sections if s["addr"] <= st["addr"] < s["addr"] + s["size"]),
            None,
        )
        if owner is None or owner["category"] not in ("bss", "data"):
            continue
        ram[owner["category"]] -= st["size"]
        ram["task_stacks"] += st["size"]
        task_stacks.append({"name": st["name"], "size": st["size"]})

    # FreeRTOS: the kernel heap is a static array in .bss; task stacks and
    # kernel objects are allocated from it at runtime.
    rtos_heap_note = None
    for h in rtos_heaps:
        owner = next(
            (s for s in ram_sections if s["addr"] <= h["addr"] < s["addr"] + s["size"]),
            None,
        )
        if owner is None or owner["category"] != "bss":
            continue
        ram["bss"] -= h["size"]
        ram["rtos_heap"] += h["size"]
        rtos_heap_note = f"FreeRTOS heap ({h['name']}): task stacks and kernel objects are allocated from it at runtime"

    # BLE examples auto-size the ICall heap to the gap between the end of the
    # SRAM group (heapStart) and the system stack (heapEnd).
    heap_note = None
    if "heapStart" in symbols and "heapEnd" in symbols:
        auto_heap = symbols["heapEnd"] - symbols["heapStart"]
        if auto_heap > 0:
            ram["heap"] += auto_heap
            heap_note = "auto-sized: all SRAM between heapStart and heapEnd"

    def totals(kind_is_ram: bool):
        regs = [r for r in regions if is_ram_region(r) == kind_is_ram]
        return sum(r["length"] for r in regs), [r["name"] for r in regs]

    flash_total, flash_regions = totals(False)
    ram_total, ram_regions = totals(True)
    flash_used = sum(flash.values())
    ram_used = sum(ram.values())

    return {
        "flash": {
            "total": flash_total,
            "used": flash_used,
            "regions": flash_regions,
            "breakdown": flash,
        },
        "ram": {
            "total": ram_total,
            "used": ram_used,
            "static": ram_used - ram["heap"] - ram["rtos_heap"],
            "regions": ram_regions,
            "breakdown": ram,
            "heap_note": heap_note,
            "rtos_heap_note": rtos_heap_note,
            "task_stacks": task_stacks,
        },
        "regions": [
            {k: r[k] for k in ("name", "origin", "length", "linker_used", "attr")} for r in regions
        ],
        "sections": sorted(
            [
                {k: s[k] for k in ("name", "region", "addr", "size", "category")}
                for s in flash_sections + ram_sections
            ],
            key=lambda s: s["addr"],
        ),
    }


def example_identity(map_path: Path) -> dict:
    # examples/rtos/<board>/<stack>/<example>/<rtos>/<toolchain>/<name>.map
    parts = map_path.parts
    try:
        i = parts.index("rtos")
        board, stack, example, rtos, toolchain = parts[i + 1 : i + 6]
    except (ValueError, IndexError):
        board = stack = rtos = toolchain = "?"
        example = map_path.stem
    return {
        "board": board,
        "stack": stack,
        "example": example,
        "rtos": rtos,
        "toolchain": toolchain,
        "path": map_path.as_posix(),
    }


def load_conn_estimates(path: str | None) -> dict:
    """conn_heap_estimate.py --json output, keyed by (board, example, rtos)."""
    if not path:
        return {}
    try:
        rows = json.loads(Path(path).read_text())
    except Exception as exc:
        print(f"warning: no connection estimates ({path}: {exc})", file=sys.stderr)
        return {}
    out = {}
    for r in rows:
        out[(r["board"], r["example"], r["rtos"])] = {
            "status": r["status"],
            "error": r.get("error", ""),
            "max_conns": r.get("config", {}).get("max_conns"),
            "device_family_id": r.get("config", {}).get("device_family_id"),
            "summary": r.get("summary"),
            "items": [{k: i[k] for k in ("bucket", "name", "bytes", "basis")} for i in r.get("items", [])],
        }
    return out


def load_hil_baseline(path: str | None) -> dict:
    """Hardware-measured idle heap (.github/data/hil_heap_baseline.json), keyed by (board, example, rtos)."""
    if not path:
        return {}
    try:
        d = json.loads(Path(path).read_text())
    except Exception as exc:
        print(f"warning: no HIL baseline ({path}: {exc})", file=sys.stderr)
        return {}
    meta = {k: d.get(k, "") for k in ("measured", "sdk", "description")}
    return {(e["board"], e["example"], e["rtos"]): {**meta, **e} for e in d.get("entries", [])}


# Device families that share one BLE stack library build (DeviceFamily_ID,
# ti/devices/DeviceFamily.h): start-up heap measured on one board applies to
# its siblings.
STACK_FAMILY = {4: "CC13X2/CC26X2", 5: "CC13X2/CC26X2", 13: "CC13X2/CC26X2",
                10: "CC13X2X7/CC26X2X7", 11: "CC13X2X7/CC26X2X7", 14: "CC13X2X7/CC26X2X7",
                15: "CC13X4/CC26X4", 16: "CC13X4/CC26X4", 17: "CC13X4/CC26X4"}


def load_hil_census(path: str | None) -> tuple[dict, dict]:
    """Start-up heap read over JTAG (hil_heap_census.json): keyed by
    (board, example, rtos), and by (stack family, example, rtos) for boards
    that were not measured."""
    if not path:
        return {}, {}
    try:
        d = json.loads(Path(path).read_text())
    except Exception as exc:
        print(f"warning: no HIL census ({path}: {exc})", file=sys.stderr)
        return {}, {}
    meta = {k: d.get(k, "") for k in ("sdk", "description")}
    exact, by_family = {}, {}
    for e in d.get("entries", []):
        e = {**meta, **e}
        exact[(e["board"], e["example"], e["rtos"])] = e
        # Same DeviceFamily_ID first, then any family sharing the stack library.
        by_family.setdefault((e.get("device_family_id"), e["example"], e["rtos"]), e)
        fam = STACK_FAMILY.get(e.get("device_family_id"))
        if fam:
            by_family.setdefault((fam, e["example"], e["rtos"]), e)
    return exact, by_family


def startup_for(key: tuple, conn: dict | None, exact: dict, by_family: dict) -> dict | None:
    """The census for this project: measured on its own board, else on a
    board whose device family shares the stack library."""
    if key in exact:
        return {**exact[key], "source": "measured"}
    fid = (conn or {}).get("device_family_id")
    e = by_family.get((fid, key[1], key[2])) if fid is not None else None
    fam = STACK_FAMILY.get(fid)
    if not e and fam:
        e = by_family.get((fam, key[1], key[2]))
    return {**e, "source": "extrapolated"} if e else None


def cmd_collect(args) -> int:
    conn = load_conn_estimates(args.conn_estimate)
    hil = load_hil_baseline(args.hil_baseline)
    census, census_family = load_hil_census(args.hil_census)
    results, failures = [], []
    for root in args.dirs:
        for map_path in sorted(Path(root).rglob("*.map")):
            # Multi-step OAD builds leave extra maps: build_examples.py's
            # symlink for TI's prebuild, and the prebuild's half-mode test
            # build saved under msOadTemp/. Only the real link map counts.
            if map_path.is_symlink() or "msOadTemp" in map_path.parts:
                continue
            ident = example_identity(map_path)
            if args.toolchain and ident["toolchain"] != args.toolchain:
                continue
            try:
                entry = {**ident, "sdk": args.sdk or "", **parse_map(map_path)}
            except Exception as exc:  # keep going; report at the end
                failures.append(f"{map_path}: {exc}")
                continue
            key = (ident["board"], ident["example"], ident["rtos"])
            if key in conn:
                entry["conn"] = conn[key]
            if key in hil:
                entry["hil"] = hil[key]
            st = startup_for(key, conn.get(key), census, census_family)
            if st:
                entry["startup"] = st
            results.append(entry)
    for f in failures:
        print(f"warning: skipped {f}", file=sys.stderr)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"examples": results}, indent=1))
    print(f"collected {len(results)} map file(s) -> {out}")
    return 0 if results else 1


# --------------------------------------------------------------------------
# Static site
# --------------------------------------------------------------------------
#
# One build's site (all links relative, so it works from any URL prefix):
#   index.html                    one card per board (EVM)
#   <board>/index.html            one card per example on that board
#   <board>/<example>/index.html  memory detail, with an RTOS/toolchain picker
#   table.html                    every example in one sortable table
#   data.json                     everything (read by the `index` command)

SITE_TITLE = "ble5stack example memory usage"
RTOS_LABELS = {"tirtos7": "TI-RTOS 7", "freertos": "FreeRTOS", "nortos": "No RTOS"}
TOOLCHAIN_LABELS = {"ticlang": "TI Clang", "gcc": "GCC", "iar": "IAR"}


def ordered(values, labels: dict) -> list[str]:
    """Unique values, those in `labels` first (in its order), then the rest."""
    order = list(labels)
    return sorted(set(values), key=lambda v: (order.index(v) if v in order else len(order), v))


def esc(s) -> str:
    return html.escape(str(s))


def kb(n: int) -> str:
    return f"{n / 1024:.{2 if n < 10240 else 1}f} KB"


def size(n: int) -> str:
    """Memory size for a device total: whole KB when exact."""
    return f"{n // 1024} KB" if n % 1024 == 0 else kb(n)


def pct(used: int, total: int) -> str:
    p = 100 * used / total if total else 0
    return f'<span class="pct{" hi" if p >= 90 else ""}">{p:.1f}%</span>'


def sdk_label(sdk: str) -> str:
    name, version = split_sdk(sdk)
    return f"{SDK_LABELS.get(name, name)} {version}".strip()


def chips(values, kind: str, labels: dict) -> str:
    return "".join(
        f'<span class="chip {kind}" title="{esc(v)}">{esc(labels.get(v, v))}</span>' for v in values
    )


def safe_dir(name: str) -> bool:
    return name not in ("", ".", "..") and not set(name) & set("/\\")


def to_js(obj) -> str:
    return json.dumps(obj, separators=(",", ":")).replace("</", "<\\/")


def shell(title: str, crumbs: list[tuple[str, str | None]], body: str, script: str = "") -> str:
    nav = ' <span class="sep">›</span> '.join(
        f'<a href="{href}">{esc(label)}</a>' if href else f'<span aria-current="page">{esc(label)}</span>'
        for label, href in crumbs
    )
    parts = {"TITLE": esc(title), "CSS": SITE_CSS, "CRUMBS": nav, "BODY": body,
             "SCRIPT": f"<script>\n{script}\n</script>" if script else ""}
    # One pass, so text inside BODY can't be mistaken for a placeholder.
    return re.sub(r"__(TITLE|CSS|CRUMBS|BODY|SCRIPT)__", lambda m: parts[m.group(1)], SHELL)


def build_meta(meta: dict, extra: list[str]) -> str:
    bits = [f"Generated {esc(meta['generated'])}"]
    for sdk in filter(None, meta.get("sdk", "").split(", ")):
        bits.append(f"<code>{esc(sdk_label(sdk))}</code>")
    if meta.get("ref"):
        bits.append(f"<code>{esc(meta['ref'])}</code>")
    if meta.get("commit"):
        bits.append(f"commit <code>{esc(meta['commit'][:10])}</code>")
    if meta.get("run_url"):
        bits.append(f'<a href="{esc(meta["run_url"])}">CI run</a>')
    return '<div class="meta">' + " · ".join(bits + extra) + "</div>"


def filter_box(placeholder: str, extra: str = "") -> str:
    return (f'<div class="toolbar"><input id="q" type="search" placeholder="{esc(placeholder)}" '
            f'aria-label="{esc(placeholder)}">{extra}</div>')


def variant_key(e: dict):
    rank = lambda v, labels: list(labels).index(v) if v in labels else len(labels)
    return (rank(e["rtos"], RTOS_LABELS), e["rtos"], rank(e["toolchain"], TOOLCHAIN_LABELS), e["toolchain"])


def board_tile(board: str, entries: list[dict], prefix: str = "") -> str:
    examples = {e["example"] for e in entries}
    rtoses = ordered((e["rtos"] for e in entries), RTOS_LABELS)
    tcs = ordered((e["toolchain"] for e in entries), TOOLCHAIN_LABELS)
    sdks = ", ".join(sorted({sdk_label(e["sdk"]) for e in entries if e.get("sdk")}))
    flash_total = max(e["flash"]["total"] for e in entries)
    ram_total = max(e["ram"]["total"] for e in entries)
    q = " ".join([board, *rtoses, *tcs, *(RTOS_LABELS.get(r, r) for r in rtoses)]).lower()
    n = len(examples)
    return f"""<a class="tile" href="{prefix}{quote(board)}/index.html" data-q="{esc(q)}">
  <div class="tile-head"><h2>{esc(board)}</h2><span class="count"><b>{n}</b> example{"s" if n != 1 else ""}</span></div>
  <div class="sub">{esc(sdks)}</div>
  <dl class="facts">
    <dt>RTOS</dt><dd>{chips(rtoses, "rtos", RTOS_LABELS)}</dd>
    <dt>Toolchain</dt><dd>{chips(tcs, "tc", TOOLCHAIN_LABELS)}</dd>
    <dt>Memory</dt><dd>{size(flash_total)} flash · {size(ram_total)} SRAM</dd>
  </dl>
</a>"""


def example_tile(example: str, entries: list[dict]) -> str:
    entries = sorted(entries, key=variant_key)
    stacks = ", ".join(sorted({e["stack"] for e in entries}))
    rows = "".join(
        f"""<li><span class="chips">{chips([e["rtos"]], "rtos", RTOS_LABELS)}{chips([e["toolchain"]], "tc", TOOLCHAIN_LABELS)}</span>
  <span class="nums">{kb(e["flash"]["used"])} flash ({pct(e["flash"]["used"], e["flash"]["total"])}) · {kb(e["ram"]["static"])} SRAM</span></li>"""
        for e in entries
    )
    q = " ".join([example, stacks, *(e["rtos"] for e in entries), *(e["toolchain"] for e in entries)]).lower()
    return f"""<a class="tile" href="{quote(example)}/index.html" data-q="{esc(q)}">
  <div class="tile-head"><h2>{esc(example)}</h2></div>
  <div class="sub">{esc(stacks)}</div>
  <ul class="variants">{rows}</ul>
</a>"""


def group_boards(examples: list[dict]) -> dict[str, dict[str, list[dict]]]:
    """{board: {example: [variants]}}, skipping names unusable as directories."""
    boards: dict[str, dict[str, list[dict]]] = {}
    for e in examples:
        if safe_dir(e["board"]) and safe_dir(e["example"]):
            boards.setdefault(e["board"], {}).setdefault(e["example"], []).append(e)
        else:
            print(f"warning: skipped {e['path']}: unusable board/example name", file=sys.stderr)
    return boards


def build_index_page(payload: dict, title: str, crumbs: list, prefix: str = "") -> str:
    """One card per board. `prefix` is the build directory, relative to the page."""
    meta, examples = payload["meta"], payload["examples"]
    boards = group_boards(examples)
    tiles = "\n".join(board_tile(b, [e for v in exs.values() for e in v], prefix) for b, exs in boards.items())
    body = f"""<h1>{esc(title)}</h1>
{build_meta(meta, [f"{len(boards)} boards", f"{len(examples)} projects"])}
{filter_box("Filter boards…", f'<a href="{prefix}table.html">All examples in one table →</a>')}
<div class="tiles">{tiles}</div>
<p class="empty" id="none" hidden>No boards match.</p>"""
    return shell(title, crumbs, body, FILTER_JS)


def cmd_site(args) -> int:
    examples = []
    for p in args.inputs:
        for f in sorted(Path(p).rglob("*.json")) if Path(p).is_dir() else [Path(p)]:
            examples.extend(json.loads(f.read_text()).get("examples", []))
    examples.sort(key=lambda e: (e["board"], e["example"], e["rtos"], e["toolchain"]))

    meta = {
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": args.commit or "",
        "ref": args.ref or "",
        "run_url": args.run_url or "",
        "sdk": ", ".join(sorted({e.get("sdk", "") for e in examples} - {""})),
        "title": args.title,
    }
    cats = {"flash_categories": FLASH_CATEGORIES, "ram_categories": RAM_CATEGORIES}
    payload = {"meta": meta, **cats, "examples": examples}

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "data.json").write_text(json.dumps(payload, indent=1))

    boards = group_boards(examples)
    build = meta["commit"][:10] or "Build"
    up = lambda n: "../" * n + "index.html"
    # The site root's index.html shows the newest build; builds.html lists them all.
    builds = lambda n: "../" * n + "builds.html"

    (out / "index.html").write_text(
        build_index_page(payload, args.title, [("All builds", builds(1)), (build, None)]))

    for board, exs in boards.items():
        entries = [e for v in exs.values() for e in v]
        bdir = out / board
        bdir.mkdir(exist_ok=True)
        rtoses = ordered((e["rtos"] for e in entries), RTOS_LABELS)
        tcs = ordered((e["toolchain"] for e in entries), TOOLCHAIN_LABELS)
        sdks = ", ".join(sorted({sdk_label(e["sdk"]) for e in entries if e.get("sdk")}))
        tiles = "\n".join(example_tile(x, v) for x, v in sorted(exs.items()))
        body = f"""<h1>{esc(board)}</h1>
<div class="meta">{esc(sdks)} · {len(exs)} examples · {len(entries)} projects</div>
<dl class="facts page-facts">
  <dt>RTOS</dt><dd>{chips(rtoses, "rtos", RTOS_LABELS)}</dd>
  <dt>Toolchain</dt><dd>{chips(tcs, "tc", TOOLCHAIN_LABELS)}</dd>
</dl>
{filter_box("Filter examples…")}
<div class="tiles">{tiles}</div>
<p class="empty" id="none" hidden>No examples match.</p>"""
        (bdir / "index.html").write_text(shell(
            f"{board} · {args.title}", [("All builds", builds(2)), (build, up(1)), (board, None)], body, FILTER_JS))

        for example, variants in exs.items():
            edir = bdir / example
            edir.mkdir(exist_ok=True)
            data = {
                **cats,
                "variants": variants,
                "rtoses": ordered((v["rtos"] for v in variants), RTOS_LABELS),
                "toolchains": ordered((v["toolchain"] for v in variants), TOOLCHAIN_LABELS),
                "labels": {"rtos": RTOS_LABELS, "toolchain": TOOLCHAIN_LABELS},
            }
            sdks = ", ".join(sorted({sdk_label(v["sdk"]) for v in variants if v.get("sdk")}))
            stacks = ", ".join(sorted({v["stack"] for v in variants}))
            body = f"""<h1>{esc(example)}</h1>
<div class="meta">{esc(board)} · {esc(stacks)} · {esc(sdks)}</div>
<div class="picker">
  <div class="seg-group"><span class="lbl" id="rtos-lbl">RTOS</span>
    <div class="seg" id="rtos" role="group" aria-labelledby="rtos-lbl"></div></div>
  <div class="seg-group"><span class="lbl" id="tc-lbl">Toolchain</span>
    <div class="seg" id="tc" role="group" aria-labelledby="tc-lbl"></div></div>
</div>
<div id="view"></div>
{NOTES}"""
            (edir / "index.html").write_text(shell(
                f"{example} · {board}",
                [("All builds", builds(3)), (build, up(2)), (board, up(1)), (example, None)],
                body, f"const DATA = {to_js(data)};\n{HELPERS_JS}\n{EXAMPLE_JS}"))

    # Everything in one sortable table (the original report view).
    (out / "table.html").write_text(shell(
        f"All examples · {args.title}", [("All builds", builds(1)), (build, "index.html"), ("All examples", None)],
        TABLE_BODY.replace("__META__", build_meta(meta, [f"{len(examples)} projects"])),
        f"const DATA = {to_js(payload)};\n{HELPERS_JS}\n{TABLE_JS}"))

    pages = 2 + len(boards) + sum(len(x) for x in boards.values())
    print(f"wrote {len(examples)} project(s) on {len(boards)} board(s) -> {out} ({pages} pages)")
    return 0


SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>__CSS__</style>
</head>
<body>
<main>
<nav class="crumbs" aria-label="Breadcrumb">__CRUMBS__</nav>
__BODY__
</main>
__SCRIPT__
</body>
</html>
"""

SITE_CSS = r"""
:root {
  --bg: #f7f7f5; --panel: #ffffff; --text: #1d1d1b; --muted: #6b6b66;
  --border: #e2e1dc; --track: #ecebe6; --accent: #2f6fde; --on-accent: #ffffff;
  --c1: #2f6fde; --c2: #e07a2f; --c3: #2f9e6e; --c4: #9b59b6;
  --c5: #d4a017; --c6: #c0392b; --c7: #1abc9c; --c8: #c2549a; --c9: #7f8c8d;
  --warn: #c0392b;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #161615; --panel: #1f1f1d; --text: #ecebe6; --muted: #9a9993;
    --border: #33332f; --track: #2a2a27; --accent: #6b9cf0; --on-accent: #10131a;
    --c1: #5b8ff0; --c2: #f0954f; --c3: #4cc08c; --c4: #b57fd0;
    --c5: #e6b93a; --c6: #e0605a; --c7: #3cd3b4; --c8: #e48bbd; --c9: #9aa5a6;
    --warn: #e0605a;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 20px 16px 48px; }
h1 { font-size: 22px; margin: 0 0 4px; overflow-wrap: anywhere; }
a { color: var(--accent); }
[hidden] { display: none !important; }
.muted { color: var(--muted); }
.meta { color: var(--muted); font-size: 13px; margin-bottom: 16px; }
.meta code { font-size: 12px; }
.crumbs { font-size: 13px; color: var(--muted); margin-bottom: 14px; overflow-wrap: anywhere; }
.crumbs a { text-decoration: none; }
.crumbs a:hover { text-decoration: underline; }
.crumbs .sep { margin: 0 2px; }
.crumbs [aria-current] { color: var(--text); }

/* Filter box above the card grids */
.toolbar { display: flex; gap: 8px 16px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
.toolbar input { flex: 1 1 220px; max-width: 360px; background: var(--panel); color: var(--text);
  border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font: inherit; }
.toolbar a { font-size: 13px; }

/* Board and example cards */
.tiles { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 290px), 1fr)); gap: 14px; }
.tile { display: flex; flex-direction: column; gap: 8px; min-width: 0; background: var(--panel);
  border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; color: inherit;
  text-decoration: none; transition: border-color .15s, box-shadow .15s; }
.tile:hover, .tile:focus-visible { border-color: var(--accent); outline: none;
  box-shadow: 0 4px 14px color-mix(in srgb, var(--accent) 16%, transparent); }
.tile-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
.tile h2 { margin: 0; font-size: 15px; overflow-wrap: anywhere; }
.tile .count { color: var(--muted); font-size: 12px; white-space: nowrap; }
.tile .count b { color: var(--text); font-size: 18px; font-variant-numeric: tabular-nums; }
.tile .sub { color: var(--muted); font-size: 12px; margin-top: -6px; }
.facts { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; margin: 0; font-size: 13px; align-items: center; }
.facts dt { color: var(--muted); font-size: 12px; }
.facts dd { margin: 0; display: flex; flex-wrap: wrap; gap: 4px; }
.page-facts { margin-bottom: 16px; justify-content: start; }
.chips { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.chip { display: inline-block; font-size: 11.5px; line-height: 1.6; padding: 0 8px; border-radius: 999px;
  border: 1px solid var(--border); white-space: nowrap; }
.chip.rtos { background: color-mix(in srgb, var(--c1) 12%, transparent); border-color: color-mix(in srgb, var(--c1) 35%, transparent); }
.chip.tc { background: color-mix(in srgb, var(--c3) 12%, transparent); border-color: color-mix(in srgb, var(--c3) 35%, transparent); }
.variants { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.variants li { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 4px 10px; font-size: 12.5px; }
.variants .nums { color: var(--muted); font-variant-numeric: tabular-nums; }

/* RTOS / toolchain picker */
.picker { display: flex; flex-wrap: wrap; gap: 10px 24px; margin: 4px 0 18px; }
.seg-group { display: flex; align-items: center; gap: 8px; }
.seg-group .lbl { font-size: 12px; color: var(--muted); }
.seg { display: inline-flex; flex-wrap: wrap; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; background: var(--panel); }
.seg button { font: inherit; font-size: 13px; padding: 6px 14px; border: 0; background: transparent; color: var(--text); cursor: pointer; }
.seg button + button { border-left: 1px solid var(--border); }
.seg button:hover:not(:disabled):not([aria-pressed="true"]) { background: var(--track); }
.seg button[aria-pressed="true"] { background: var(--accent); color: var(--on-accent); }
.seg button:disabled { color: var(--muted); opacity: .55; cursor: not-allowed; }
.seg button:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }

/* Summary figures on the example page */
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)); gap: 14px; margin-bottom: 8px; }
.stat { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; min-width: 0; }
.stat .k { font-size: 12px; color: var(--muted); }
.stat .v { font-size: 24px; font-weight: 600; font-variant-numeric: tabular-nums; }
.stat .s { font-size: 12px; color: var(--muted); margin-bottom: 8px; min-height: 1.45em; }
.stat .bar { min-width: 0; }
#view > .grid { margin-top: 18px; }

/* Shared report pieces (table page and example page) */
.controls { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
.controls input, .controls select { background: var(--panel); color: var(--text);
  border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font: inherit; }
.controls input { flex: 1 1 220px; }
.legend { display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 12px; color: var(--muted); margin: 6px 0; }
.legend span::before { content: ""; display: inline-block; width: 10px; height: 10px;
  border-radius: 2px; margin-right: 5px; vertical-align: -1px; background: var(--sw); }
.tablewrap { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: middle; }
th { font-size: 12px; color: var(--muted); font-weight: 600; user-select: none; white-space: nowrap; }
th[data-sort] { cursor: pointer; }
th.num { text-align: right; }
th[data-sort]::after { content: " \2195"; opacity: .4; }
tr.row { cursor: pointer; }
tr.row:hover td { background: color-mix(in srgb, var(--accent) 6%, transparent); }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.name { font-weight: 600; overflow-wrap: anywhere; }
td.name small { display: block; font-weight: 400; color: var(--muted); }
td.name a { color: inherit; text-decoration: none; }
td.name a:hover { color: var(--accent); text-decoration: underline; }
.bar { display: flex; height: 12px; min-width: 160px; background: var(--track); border-radius: 3px; overflow: hidden; }
.bar i { display: block; height: 100%; }
.pct { font-size: 12px; color: var(--muted); }
.pct.hi { color: var(--warn); font-weight: 600; }
tr.detail > td { background: var(--bg); padding: 14px 16px 18px; }
/* Keeps the detail cards from widening the main table's columns. */
.detailwrap { width: 0; min-width: 100%; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 18px; }
.card { min-width: 0; overflow-x: auto; background: var(--panel); border: 1px solid var(--border);
  border-radius: 8px; padding: 12px 14px; }
.card h3 { margin: 0 0 8px; font-size: 14px; }
.card table { width: 100%; }
.card table td, .card table th { padding: 4px 6px; font-size: 13px; cursor: default; white-space: normal; }
.card table td.num, .card table th.num { white-space: nowrap; }
.card code { overflow-wrap: anywhere; }
.card tr.total td { font-weight: 600; border-bottom: 0; }
.card.wide { grid-column: 1 / -1; }
.card td.addr code { overflow-wrap: normal; white-space: nowrap; }
.sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: -1px; }
.note { color: var(--muted); font-size: 12px; margin-top: 6px; overflow-wrap: anywhere; }
details summary { cursor: pointer; color: var(--muted); font-size: 12px; margin-top: 8px; }
.empty { padding: 32px; text-align: center; color: var(--muted); }
.card .bar { margin: 4px 0 8px; height: 14px; }
.card h4 { margin: 12px 0 4px; font-size: 13px; }
.basis { color: var(--muted); font-size: 12px; }
@media (max-width: 760px) {
  .bars { display: none; }
  th, td { padding: 6px 6px; }
  th { white-space: normal; }
  td.name small { font-size: 11px; }
  .bar { min-width: 0; }
  main { padding: 14px 16px 40px; }
  tr.detail > td { padding: 10px 8px 14px; }
  .seg-group { flex-wrap: wrap; }
}
"""

NOTES = """<p class="note">SRAM static = .data + .bss + task stacks + system stack + vectors + DMA tables
  (excludes the BLE heap and the FreeRTOS heap).
  The BLE heap is auto-sized to the SRAM left between <code>heapStart</code> and <code>heapEnd</code>,
  so SRAM normally reads as fully allocated.
  Heap / conn = estimated heap cost of one BLE connection (<code>conn_heap_estimate.py</code>,
  calibrated on hardware); most of it is reserved at start-up for every connection slot.</p>"""

# Card filter on the build index and board pages.
FILTER_JS = r"""
const q = document.getElementById("q"), none = document.getElementById("none");
const tiles = [...document.querySelectorAll(".tile")];
q.addEventListener("input", () => {
  const s = q.value.trim().toLowerCase();
  let n = 0;
  tiles.forEach(t => { const hit = !s || t.dataset.q.includes(s); t.hidden = !hit; n += hit; });
  none.hidden = n > 0;
});
"""

# Rendering helpers shared by the example page and the table page.
HELPERS_JS = r"""
const COLORS = ["--c1","--c2","--c3","--c4","--c5","--c6","--c7","--c8"];
// "Other" is always the last category and always grey.
const color = (i, n) => i === n - 1 ? "var(--c9)" : `var(${COLORS[i % COLORS.length]})`;
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const kb = (n) => (n / 1024).toFixed(n < 10240 ? 2 : 1) + " KB";
const hex = (n) => "0x" + n.toString(16).padStart(8, "0");

function legendHtml(cats, label) {
  return `<b>${label}</b>` + cats.map(([k, l], i) => `<span style="--sw:${color(i, cats.length)}">${esc(l)}</span>`).join("");
}
function bar(part, cats) {
  const total = part.total || 1;
  return `<div class="bar" title="${kb(part.used)} of ${kb(part.total)}">` + cats.map(([k, l], i) => {
    const v = part.breakdown[k] || 0;
    return v ? `<i style="width:${(100 * v / total).toFixed(2)}%;background:${color(i, cats.length)}" title="${esc(l)}: ${kb(v)}"></i>` : "";
  }).join("") + "</div>";
}
function pct(used, total) {
  const p = total ? 100 * used / total : 0;
  return `<span class="pct${p >= 90 ? " hi" : ""}">${p.toFixed(1)}%</span>`;
}
function catTable(part, cats) {
  const total = part.total || 1;
  const row = (label, v, cls = "") =>
    `<tr${cls}><td>${label}</td><td class="num" title="${v.toLocaleString()} bytes">${kb(v)}</td>
      <td class="num">${(100 * v / total).toFixed(1)}%</td></tr>`;
  const rows = cats.map(([k, l], i) => {
    const v = part.breakdown[k] || 0;
    return v ? row(`<span class="sw" style="background:${color(i, cats.length)}"></span>${esc(l)}`, v) : "";
  }).join("");
  const free = Math.max(part.total - part.used, 0);
  return `<table><tr><th>Category</th><th class="num">Size</th><th class="num">%</th></tr>${rows}
    ${row("Free", free)}${row("Total", part.total, ' class="total"')}</table>
    <div class="note">Regions: ${esc(part.regions.join(" + "))}. Hover a size for exact bytes.</div>`;
}
function detail(e) {
  const stacks = e.ram.task_stacks.length
    ? `<table><tr><th>Task stack</th><th class="num">Bytes</th></tr>` +
      e.ram.task_stacks.map(s => `<tr><td><code>${esc(s.name)}</code></td><td class="num">${s.size.toLocaleString()}</td></tr>`).join("") +
      `<tr><td><code>.stack</code> (system/ISR)</td><td class="num">${(e.ram.breakdown.system_stack || 0).toLocaleString()}</td></tr></table>`
    : "";
  const regions = `<table><tr><th>Region</th><th>Origin</th><th class="num">Length (B)</th><th class="num">Linker used (B)</th><th>Attr</th></tr>` +
    e.regions.map(r => `<tr><td>${esc(r.name)}</td><td class="addr"><code>${hex(r.origin)}</code></td>
      <td class="num">${r.length.toLocaleString()}</td><td class="num">${r.linker_used.toLocaleString()}</td>
      <td>${esc(r.attr)}</td></tr>`).join("") + "</table>";
  const sections = `<table><tr><th>Section</th><th>Region</th><th>Category</th><th>Address</th><th class="num">Bytes</th></tr>` +
    e.sections.map(s => `<tr><td><code>${esc(s.name)}</code></td><td>${esc(s.region)}</td><td>${esc(s.category)}</td>
      <td class="addr"><code>${hex(s.addr)}</code></td><td class="num">${s.size.toLocaleString()}</td></tr>`).join("") + "</table>";
  return `<div class="grid">
    ${heapCard(e)}
    <div class="card"><h3>Flash</h3>${catTable(e.flash, DATA.flash_categories)}</div>
    <div class="card"><h3>SRAM</h3>${catTable(e.ram, DATA.ram_categories)}
      ${e.ram.heap_note ? `<div class="note">Heap ${esc(e.ram.heap_note)}.</div>` : ""}
      ${e.ram.rtos_heap_note ? `<div class="note">${esc(e.ram.rtos_heap_note)}.</div>` : ""}</div>
    <div class="card"><h3>Stacks</h3>${stacks || `<div class="note">No statically allocated task stacks${
      e.ram.rtos_heap_note ? " (FreeRTOS allocates them from its heap)" : ""}. System stack: ${(e.ram.breakdown.system_stack || 0).toLocaleString()} B.</div>`}</div>
    <div class="card wide"><h3>Memory regions</h3>${regions}
      <details><summary>Output sections</summary>${sections}</details>
      <div class="note"><code>${esc(e.path)}</code></div></div>
  </div>`;
}

// BLE heap at idle: connection-slot tables, other start-up allocations (by
// category, from the HIL heap census where there is one) and free.
const B = (n) => `${Math.round(n).toLocaleString()} B`;
const STARTUP_CATS = ["Task stacks", "BLE controller", "BLE host", "RTOS / POSIX objects", "ICall / OSAL",
                      "Drivers", "Application / other"];
const catColor = (k) => `--c${2 + Math.max(STARTUP_CATS.indexOf(k), 0) % 7}`;
function heapCard(e) {
  const c = e.conn, h = e.hil, st = e.startup, heap = e.ram.breakdown.heap || 0;
  if (!c && !h && !st) return "";
  const cs = c && c.status === "ok" && c.summary ? c.summary : null;
  if (!cs && !st) {
    return `<div class="card wide"><h3>BLE heap</h3><div class="note">No per-connection estimate${
      c ? `: ${esc(c.status)}${c.error ? " (" + esc(c.error) + ")" : ""}` : ""}.</div></div>`;
  }
  const n = cs ? c.max_conns : st.max_conns;
  const reserveEst = cs ? cs.reserved_all_slots : null;
  const meas = !st && h && h.idle_by_max_conns && h.idle_by_max_conns[String(n)];
  const row = (label, v, extra = "", cls = "") =>
    `<tr${cls}><td>${label}</td><td class="num" title="${Math.round(v).toLocaleString()} bytes">${B(v)}</td><td class="basis">${extra}</td></tr>`;
  const seg = (v, col, label) => v > 0 && heap
    ? `<i style="width:${(100 * v / heap).toFixed(2)}%;background:var(${col})" title="${esc(label)}: ${B(v)}"></i>` : "";
  const sw = (col, title, text) => `<span style="--sw:var(${col})" title="${title}">${text}</span>`;

  let base = row("Heap size (auto-sized)", heap, "from the map file") +
    `<tr><td>Connection slots (<code>MAX_NUM_BLE_CONNS</code>)</td><td class="num">${n}</td><td></td></tr>`;
  let bar = "", legend = "", startup = "", free;
  if (st) {
    const own = st.source === "measured";
    const where = own ? `measured on this board` : `measured on ${esc(st.board)} (same stack library)`;
    const slots = own || reserveEst == null ? st.per_slot_tables : reserveEst;
    const cats = Object.entries(st.categories || {});
    free = Math.max(heap - slots - st.startup, 0);
    base += row("Connection-slot tables", slots, own || reserveEst == null
        ? `measured: tables sized by <code>MAX_NUM_BLE_CONNS</code> (${n} slots)`
        : `estimated: ${n} × ${B(cs.reserved_per_slot)}`) +
      row("Other start-up allocations", st.startup, where) +
      row("Used at idle", slots + st.startup, own ? "measured" : "estimated reserve + measured start-up", ' class="total"') +
      row("Free at idle", free, own ? "heap size − used" : "estimated");
    bar = seg(slots, "--c1", "Connection-slot tables") + cats.map(([k, v]) => seg(v, catColor(k), k)).join("");
    legend = sw("--c1", B(slots), `Connection slots: ${kb(slots)}`) +
      cats.map(([k, v]) => sw(catColor(k), B(v), `${esc(k)}: ${kb(v)}`)).join("") +
      sw("--track", B(free), `Free: ${kb(free)}`);
    const blocks = (st.blocks || []).map(b => `<tr><td>${esc(b.label)}</td><td>${esc(b.category)}</td>
      <td class="num">${b.blocks}</td><td class="num">${b.bytes.toLocaleString()}</td></tr>`).join("");
    startup = `<h4>Other start-up allocations (${where})</h4><table>` +
      cats.map(([k, v]) => row(`<span class="sw" style="background:var(${catColor(k)})"></span>${esc(k)}`, v,
        `${(100 * v / st.startup).toFixed(0)}%`)).join("") + row("Total", st.startup, "", ' class="total"') + `</table>
      <details><summary>Heap blocks at idle (${esc(st.board)}, ${st.max_conns} slots, ${B(st.used)} used)</summary><table>
      <tr><th>Block</th><th>Category</th><th class="num">Blocks</th><th class="num">Bytes</th></tr>${blocks}</table>
      <div class="note">${esc(st.description || "")} Measured ${esc(st.measured || "")}${st.sdk ? ", SDK " + esc(st.sdk) : ""}.
      Bytes include the 4-byte heap header of each block.</div></details>`;
  } else if (meas) {
    const other = Math.max(meas.used - reserveEst, 0);
    free = meas.free;
    base += row("Reserved for connections at start-up", reserveEst, `estimated: ${n} × ${B(cs.reserved_per_slot)}`) +
      row("Baseline used at idle", meas.used, `measured, ${pct(meas.used, meas.total)} of heap`, ' class="total"') +
      row("&nbsp;&nbsp;of which other start-up use", other, "measured − estimated reserve") +
      row("Free at idle", meas.free, "measured");
    bar = seg(reserveEst, "--c1", "Connection slots (estimated)") + seg(other, "--c2", "Other start-up use (measured)");
    legend = sw("--c1", B(reserveEst), `Connection slots: ${kb(reserveEst)}`) +
      sw("--c2", B(other), `Other start-up use: ${kb(other)}`) + sw("--track", B(free), `Free at idle: ${kb(free)}`);
  } else {
    free = Math.max(heap - reserveEst, 0);
    base += row("Reserved for connections at start-up", reserveEst, `estimated: ${n} × ${B(cs.reserved_per_slot)}`) +
      row("Free after connection reserve", heap - reserveEst,
        "estimated; other start-up allocations not measured for this example");
    bar = seg(reserveEst, "--c1", "Connection slots (estimated)");
    legend = sw("--c1", B(reserveEst), `Connection slots: ${kb(reserveEst)}`) +
      sw("--track", B(free), `Free (est.): ${kb(free)}`);
  }

  const perConn = cs ? `<h4>Per connection (estimated)</h4><table>
    ${row("Reserved per slot", cs.reserved_per_slot, "taken at start-up, used or not")}
    ${row("Allocated per open link", cs.connected, "freed on disconnect")}
    ${row("Steady cost of one connection", cs.steady_per_connection, "reserved + per link", ' class="total"')}
    ${row("Held while any link is up", cs.first_link, "once, not per link")}
    ${row("Transient peak per link", cs.transient_peak, "pairing, full-MTU message")}
    ${row("Shared LL TX pool", cs.shared_tx_pool, "all links, allocated as data is sent")}</table>` : "";

  const items = cs ? `<details><summary>Estimate line items</summary><table>
    <tr><th>Bucket</th><th>Item</th><th class="num">Bytes</th><th>Basis</th></tr>` +
    c.items.map(i => `<tr><td>${esc(i.bucket)}</td><td>${esc(i.name)}</td><td class="num">${i.bytes.toLocaleString()}</td>
      <td class="basis">${esc(i.basis)}</td></tr>`).join("") + `</table></details>` : "";

  let hw = "";
  if (h) {
    const builds = Object.entries(h.idle_by_max_conns || {}).sort((a, b) => a[0] - b[0]);
    const links = (role) => Object.entries((h.links || {})[role] || {}).map(([k, v]) => `${k}: ${B(v)}`).join(", ");
    hw = `<details><summary>Heap vs. connection slots on hardware (${esc(h.measured)})</summary><table>
      <tr><th class="num">Slots</th><th class="num">Used at idle</th><th class="num">Free at idle</th></tr>` +
      builds.map(([k, v]) => `<tr><td class="num">${k}</td><td class="num">${B(v.used)}</td><td class="num">${B(v.free)}</td></tr>`).join("") +
      `</table><div class="note">Measured per slot: ${B(h.per_slot)}. Heap drop opening links 1, 2, 3: central ${links("central")};
      peripheral ${links("peripheral")}. ${esc(h.description || "")} ${h.sdk ? "SDK " + esc(h.sdk) + "." : ""}</div></details>`;
  }
  const warn = !cs || c.items.some(i => i.name.startsWith("stack library")) ? "" :
    `<div class="note">No hardware calibration for this device family: reserved per slot may read ~135–200 B low.</div>`;
  return `<div class="card wide"><h3>BLE heap at idle</h3>
    <div class="bar">${bar}</div><div class="legend">${legend}</div>
    <details><summary>Details</summary>
    <table>${base}</table>${startup}${perConn}${warn}${items}${hw}
    <div class="note">Per-connection figures from <code>conn_heap_estimate.py</code>: struct sizes for this build,
      calibrated against heap measured on hardware. Start-up allocations are read from the heap of a running board.</div>
    </details></div>`;
}
"""

# Example page: RTOS/toolchain picker plus the detail view. The choice is kept
# in the URL hash (#<rtos>/<toolchain>) so a variant can be linked to.
EXAMPLE_JS = r"""
const V = DATA.variants, L = DATA.labels;
const find = (r, t) => V.find(v => v.rtos === r && v.toolchain === t);
const firstFor = (r) => DATA.toolchains.find(t => find(r, t));
let cur;
{
  const [r, t] = decodeURIComponent(location.hash.slice(1)).split("/");
  cur = find(r, t) ? {r, t} : {r: V.some(v => v.rtos === r) ? r : DATA.rtoses[0], t};
  if (!find(cur.r, cur.t)) cur.t = firstFor(cur.r);
}
function buttons(el, values, labels, selected, enabled) {
  el.innerHTML = values.map(v => `<button type="button" data-v="${esc(v)}" aria-pressed="${v === selected}"${
    enabled(v) ? "" : " disabled"} title="${esc(v)}">${esc(labels[v] || v)}</button>`).join("");
}
function stat(k, v, sub, extra = "") {
  return `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${sub}</div>${extra}</div>`;
}
function render() {
  buttons($("#rtos"), DATA.rtoses, L.rtos, cur.r, r => !!firstFor(r));
  buttons($("#tc"), DATA.toolchains, L.toolchain, cur.t, t => !!find(cur.r, t));
  const e = find(cur.r, cur.t), heap = e.ram.breakdown.heap || 0, rtosHeap = e.ram.breakdown.rtos_heap || 0;
  $("#view").innerHTML = `<div class="stats">
      ${stat("Flash used", kb(e.flash.used), `${pct(e.flash.used, e.flash.total)} of ${kb(e.flash.total)}`, bar(e.flash, DATA.flash_categories))}
      ${stat("SRAM static", kb(e.ram.static), `${pct(e.ram.static, e.ram.total)} of ${kb(e.ram.total)}`, bar(e.ram, DATA.ram_categories))}
      ${stat("Heap", kb(heap + rtosHeap), [heap && "BLE heap " + kb(heap) + (e.ram.heap_note ? " (auto-sized)" : ""),
        rtosHeap && "FreeRTOS heap " + kb(rtosHeap)].filter(Boolean).join(" · ") || "none")}
      ${e.conn && e.conn.summary ? stat("BLE heap / connection", B(e.conn.summary.steady_per_connection),
        `estimated · ${e.conn.max_conns} slot${e.conn.max_conns === 1 ? "" : "s"} reserve ${kb(e.conn.summary.reserved_all_slots)}`) : ""}
    </div>
    <div class="legend">${legendHtml(DATA.flash_categories, "Flash:")}</div>
    <div class="legend">${legendHtml(DATA.ram_categories, "SRAM:")}</div>
    ${detail(e)}`;
  history.replaceState(null, "", "#" + encodeURIComponent(cur.r) + "/" + encodeURIComponent(cur.t));
}
$("#rtos").addEventListener("click", ev => {
  const b = ev.target.closest("button:not(:disabled)"); if (!b) return;
  cur.r = b.dataset.v;
  if (!find(cur.r, cur.t)) cur.t = firstFor(cur.r);
  render();
});
$("#tc").addEventListener("click", ev => {
  const b = ev.target.closest("button:not(:disabled)"); if (!b) return;
  cur.t = b.dataset.v;
  render();
});
render();
"""

TABLE_BODY = """<h1>All examples</h1>
__META__
<div class="controls">
  <input id="q" type="search" placeholder="Filter examples…" aria-label="Filter examples">
  <select id="board" aria-label="Board"></select>
  <select id="rtos" aria-label="RTOS"></select>
  <select id="toolchain" aria-label="Toolchain"></select>
</div>
<div class="legend" id="legend-flash"></div>
<div class="legend" id="legend-ram"></div>
<div class="tablewrap">
  <table>
    <thead><tr>
      <th data-sort="example">Example</th>
      <th data-sort="flash" class="num">Flash used</th>
      <th class="bars">Flash breakdown</th>
      <th data-sort="ramstatic" class="num">SRAM static</th>
      <th data-sort="heap" class="num">Heap</th>
      <th data-sort="conn" class="num" title="Estimated steady heap cost of one BLE connection">Heap / conn</th>
      <th class="bars">SRAM breakdown</th>
    </tr></thead>
    <tbody id="rows"></tbody>
  </table>
</div>
<p class="note">Click a row for the per-category and per-section breakdown, or an example's name for its page.</p>
""" + NOTES

TABLE_JS = r"""
let sortKey = "example", sortDir = 1, shown = [];
const keyFn = {
  example: e => e.board + "/" + e.example,
  flash: e => e.flash.used,
  ramstatic: e => e.ram.static,
  heap: e => e.ram.breakdown.heap || 0,
  conn: e => (e.conn && e.conn.summary) ? e.conn.summary.steady_per_connection : -1,
};
function connCell(e) {
  const s = e.conn && e.conn.summary;
  return s ? `${B(s.steady_per_connection)}<br><span class="pct">${e.conn.max_conns} slot${e.conn.max_conns === 1 ? "" : "s"}</span>`
           : `<span class="pct">—</span>`;
}
const pageUrl = e => `${encodeURIComponent(e.board)}/${encodeURIComponent(e.example)}/index.html#` +
  `${encodeURIComponent(e.rtos)}/${encodeURIComponent(e.toolchain)}`;
function render() {
  const q = $("#q").value.toLowerCase(), b = $("#board").value, t = $("#toolchain").value, r = $("#rtos").value;
  const list = DATA.examples.filter(e =>
    (!b || e.board === b) && (!t || e.toolchain === t) && (!r || e.rtos === r) &&
    (!q || (e.example + " " + e.board).toLowerCase().includes(q)));
  list.sort((x, y) => { const a = keyFn[sortKey](x), c = keyFn[sortKey](y); return (a > c ? 1 : a < c ? -1 : 0) * sortDir; });
  shown = list;
  const tb = $("#rows");
  if (!list.length) { tb.innerHTML = `<tr><td colspan="7" class="empty">No examples match.</td></tr>`; return; }
  tb.innerHTML = list.map((e, i) => `
    <tr class="row" data-i="${i}">
      <td class="name"><a href="${pageUrl(e)}">${esc(e.example)}</a><small>${esc(e.board)} · ${esc(e.rtos)} · ${esc(e.toolchain)}</small></td>
      <td class="num">${kb(e.flash.used)}<br>${pct(e.flash.used, e.flash.total)}</td>
      <td class="bars">${bar(e.flash, DATA.flash_categories)}</td>
      <td class="num">${kb(e.ram.static)}<br>${pct(e.ram.static, e.ram.total)}</td>
      <td class="num">${kb(e.ram.breakdown.heap || 0)}</td>
      <td class="num">${connCell(e)}</td>
      <td class="bars">${bar(e.ram, DATA.ram_categories)}</td>
    </tr>
    <tr class="detail" hidden><td colspan="7"><div class="detailwrap"></div></td></tr>`).join("");
}
$("#legend-flash").innerHTML = legendHtml(DATA.flash_categories, "Flash:");
$("#legend-ram").innerHTML = legendHtml(DATA.ram_categories, "SRAM:");
const opts = (sel, key, label) => {
  const vals = [...new Set(DATA.examples.map(e => e[key]))].sort();
  sel.innerHTML = `<option value="">All ${label}</option>` + vals.map(v => `<option>${esc(v)}</option>`).join("");
};
opts($("#board"), "board", "boards");
opts($("#rtos"), "rtos", "RTOSes");
opts($("#toolchain"), "toolchain", "toolchains");
["#q", "#board", "#rtos", "#toolchain"].forEach(s => $(s).addEventListener("input", render));
document.querySelectorAll("th[data-sort]").forEach(th => th.addEventListener("click", () => {
  const k = th.dataset.sort; sortDir = sortKey === k ? -sortDir : (k === "example" ? 1 : -1); sortKey = k; render();
}));
$("#rows").addEventListener("click", ev => {
  if (ev.target.closest("a")) return;
  const tr = ev.target.closest("tr.row"); if (!tr) return;
  const d = tr.nextElementSibling, wrap = d.querySelector(".detailwrap");
  if (!wrap.childElementCount) wrap.innerHTML = detail(shown[+tr.dataset.i]);  // render on first open
  d.hidden = !d.hidden;
});
render();
"""


# Friendly column titles for SDK product names (as in .metadata/product.json).
SDK_LABELS = {
    "simplelink_cc13xx_cc26xx_sdk": "LPF2 SDK",
    "simplelink_lowpower_f3_sdk": "LPF3 SDK",
}


def split_sdk(sdk: str) -> tuple[str, str]:
    """'simplelink_cc13xx_cc26xx_sdk 8.33.00.16' -> (name, version)."""
    name, _, version = sdk.strip().rpartition(" ")
    return (name, version) if name else (sdk.strip(), "")


def cmd_index(args) -> int:
    """Write ROOT/builds.html, one row per build (ROOT/<build>/data.json), and
    ROOT/index.html, the newest build's board cards."""
    root = Path(args.root)
    builds = []
    for data in root.glob("*/data.json"):
        try:
            d = json.loads(data.read_text())
        except Exception as exc:
            print(f"warning: skipped {data}: {exc}", file=sys.stderr)
            continue
        ex = d.get("examples", [])
        sdks: dict[str, set[str]] = {}
        for e in ex:
            if e.get("sdk"):
                name, version = split_sdk(e["sdk"])
                sdks.setdefault(name, set()).add(version)
        builds.append(
            {
                "dir": data.parent.name,
                "meta": d.get("meta", {}),
                "count": len(ex),
                "boards": sorted({e["board"] for e in ex}),
                "sdks": sdks,
            }
        )
    # Newest build first.
    builds.sort(key=lambda b: (b["meta"].get("generated", ""), b["dir"]), reverse=True)

    # One version column per SDK seen in any build, known SDKs first.
    sdk_names = sorted(
        {n for b in builds for n in b["sdks"]},
        key=lambda n: (n not in SDK_LABELS, list(SDK_LABELS).index(n) if n in SDK_LABELS else 0, n),
    )
    head = (
        "<tr><th>Build</th><th>Branch</th><th>Generated</th>"
        + "".join(f'<th title="{html.escape(n)}">{html.escape(SDK_LABELS.get(n, n))}</th>' for n in sdk_names)
        + '<th class="num">Boards</th><th class="num">Examples</th><th></th></tr>'
    )

    rows = []
    for b in builds:
        m = b["meta"]
        commit = m.get("commit", "")
        label = html.escape(commit[:10] or b["dir"])
        sdk_cells = "".join(
            f"<td><code>{html.escape(', '.join(sorted(b['sdks'][n])))}</code></td>" if n in b["sdks"]
            else '<td class="muted">—</td>'
            for n in sdk_names
        )
        run = f'<a href="{html.escape(m["run_url"])}">CI run</a>' if m.get("run_url") else ""
        boards = html.escape(", ".join(b["boards"]))
        rows.append(
            f"""<tr><td><a href="{html.escape(b['dir'])}/index.html"><code>{label}</code></a></td>
<td>{html.escape(m.get('ref', ''))}</td><td>{html.escape(m.get('generated', ''))}</td>{sdk_cells}
<td class="num" title="{boards}">{len(b['boards'])}</td><td class="num">{b['count']}</td><td>{run}</td></tr>"""
        )
    cols = 6 + len(sdk_names)
    body = "\n".join(rows) or f'<tr><td colspan="{cols}" class="muted">No builds yet.</td></tr>'
    (root / "builds.html").write_text(
        INDEX_PAGE.replace("__TITLE__", html.escape(args.title))
        .replace("__HEAD__", head)
        .replace("__ROWS__", body)
        .replace("__COUNT__", str(len(builds)))
    )

    # The landing page is the newest build's board cards, linking into its directory.
    if builds:
        newest = builds[0]
        payload = json.loads((root / newest["dir"] / "data.json").read_text())
        title = payload["meta"].get("title") or SITE_TITLE
        label = payload["meta"].get("commit", "")[:10] or newest["dir"]
        page = build_index_page(payload, title, [("All builds", "builds.html"), (f"Latest build ({label})", None)],
                                prefix=quote(newest["dir"]) + "/")
    else:
        page = shell(SITE_TITLE, [("All builds", "builds.html")],
                     f'<h1>{esc(SITE_TITLE)}</h1><p class="empty">No builds yet.</p>')
    (root / "index.html").write_text(page)
    print(f"indexed {len(builds)} build(s) -> {root / 'builds.html'}; {root / 'index.html'} shows the newest")
    return 0


INDEX_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root { --bg:#f7f7f5; --panel:#fff; --text:#1d1d1b; --muted:#6b6b66; --border:#e2e1dc; --accent:#2f6fde; --warn:#c0392b; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#161615; --panel:#1f1f1d; --text:#ecebe6; --muted:#9a9993; --border:#33332f; --accent:#6b9cf0; --warn:#e0605a; }
}
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
main { max-width:1180px; margin:0 auto; padding:24px 16px 48px; }
h1 { font-size:22px; margin:0 0 4px; }
.sub { color:var(--muted); font-size:13px; margin:0 0 16px; }
a { color:var(--accent); }
.tablewrap { background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow-x:auto; }
table { width:100%; border-collapse:collapse; }
th, td { padding:8px 10px; text-align:left; border-bottom:1px solid var(--border); white-space:nowrap; }
th { font-size:12px; color:var(--muted); }
code { font-size:12.5px; }
.num { text-align:right; font-variant-numeric:tabular-nums; }
.muted { color:var(--muted); }
.hi { color:var(--warn); font-weight:600; }
</style>
</head>
<body><main>
<h1>__TITLE__</h1>
<p class="sub"><a href="index.html">Latest build</a> · __COUNT__ build(s), newest first.</p>
<div class="tablewrap"><table>
__HEAD__
__ROWS__
</table></div>
</main></body></html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="parse .map files into a JSON summary")
    c.add_argument("dirs", nargs="+", help="directories to search for .map files")
    c.add_argument("-o", "--output", required=True, help="JSON file to write")
    c.add_argument("--toolchain", help="only include maps under this toolchain directory (e.g. ticlang)")
    c.add_argument("--sdk", help="SDK name/version the examples were built against")
    c.add_argument("--conn-estimate", help="conn_heap_estimate.py --json output to attach to each example")
    c.add_argument("--hil-baseline", help="hardware-measured idle heap data (.github/data/hil_heap_baseline.json)")
    c.add_argument("--hil-census", help="start-up heap contents read on hardware (.github/data/hil_heap_census.json)")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("site", help="build the static site from JSON summaries")
    s.add_argument("inputs", nargs="+", help="JSON files or directories containing them")
    s.add_argument("-o", "--output", required=True, help="output directory")
    s.add_argument("--title", default=SITE_TITLE)
    s.add_argument("--commit")
    s.add_argument("--ref")
    s.add_argument("--run-url")
    s.set_defaults(func=cmd_site)

    i = sub.add_parser("index", help="write builds.html listing the builds under ROOT, and an index.html "
                       "showing the newest one")
    i.add_argument("root", help="directory containing one sub-directory per build")
    i.add_argument("--title", default="ble5stack example memory reports")
    i.set_defaults(func=cmd_index)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
