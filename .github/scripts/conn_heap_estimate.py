#!/usr/bin/env python3
"""Estimate the ICall heap cost of one BLE connection for each example.

Static model, calibrated against hardware (see HIL calibration below). For
every LPF2 (cc13xx_cc26xx_sdk) ticlang project given, the script

  1. asks the project's own makefile for its CFLAGS,
  2. runs SysConfig on the project's .syscfg into a temporary directory, so the
     generated headers and .opt files (MAX_NUM_BLE_CONNS, MAX_PDU_SIZE, ...)
     are exactly what the build would use,
  3. compiles a probe with tiarmclang and those flags to read the target's
     sizeof() for each per-connection stack structure, and the size of each
     allocation the application makes when it adds a connection,
  4. feeds those numbers into a heap model (model() below), plus the per-slot
     and first-link costs measured on hardware for the project's device family.

The model sorts heap use into five buckets:

  reserved   allocated at start-up for every one of maxConnNum slots, used or
             not. Lowering maxConnNum gives this back.
  connected  allocated while a link is up, freed on disconnect.
  first_link held while at least one link is up, whatever the number of links.
  transient  short-lived peaks per link: pairing, a full-MTU ATT message.
  shared     pools every connection draws from (the LL TX PDU buffers); not
             per connection, shown for context.

"Steady cost of one connection" = reserved + connected. Where an allocation
happens inside the closed-source stack library, the struct size is exact but
the allocation itself is inferred from headers; each line item says which
(basis "source", "inferred", "measured" on hardware, or "extrapolated" from a
measured sibling family). In host_test on hardware a connection's cost is
almost all reserved: about 790-815 B per MAX_NUM_BLE_CONNS slot, taken at
start-up, while opening links 2 and 3 costs nothing. Application allocations
(add-connection mallocs, encryption, pairing) come on top and are not yet
validated on hardware.

Tools come from the same variables the makefiles use: TICLANG_ARMCOMPILER and
SYSCONFIG_TOOL (environment or --ticlang/--sysconfig); failing that, the
newest install under ~/ti is used.

Usage:
  conn_heap_estimate.py ti/examples/rtos/CC26X2R1_LAUNCHXL/ble5stack/simple_peripheral
  conn_heap_estimate.py ti/examples/rtos/CC26X2R1_LAUNCHXL -v
  conn_heap_estimate.py ti/examples/rtos --json out.json --markdown out.md

Any directory works: every */ticlang/makefile underneath it is a project.
Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import glob
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

LPF2_SDK_VAR = "SIMPLELINK_CC13XX_CC26XX_SDK_INSTALL_DIR"

# Values the probe reads. Each becomes `const unsigned cm__<name> = <expr>;`.
PROBE_VALUES = {
    # configuration
    "MAX_NUM_BLE_CONNS": "MAX_NUM_BLE_CONNS",
    "MAX_NUM_PDU": "MAX_NUM_PDU",
    "MAX_PDU_SIZE": "MAX_PDU_SIZE",
    "HEAPMGR_CONFIG": "HEAPMGR_CONFIG",
    "L2CAP_HDR_SIZE": "L2CAP_HDR_SIZE",
    "GATT_NO_CLIENT": "PROBE_GATT_NO_CLIENT",
    "GAP_BOND_MGR": "PROBE_GAP_BOND_MGR",
    "GAP_CHAR_CFG_MAX": "PROBE_GAP_CHAR_CFG_MAX",
    "SC_ENABLED": "PROBE_SC_ENABLED",
    "DEVICE_FAMILY_ID": "DeviceFamily_ID",
    # controller
    "llConnState_t": "sizeof(llConnState_t)",
    "llConnExtParam_t": "sizeof(llConnExtParam_t)",
    "taskInfo_t": "sizeof(taskInfo_t)",
    # host
    "linkDBItem_t": "sizeof(linkDBItem_t)",
    "linkDBExtraItem_t": "sizeof(linkDBExtraItem_t)",
    "linkDBLocalAddrDuringConnEst_t": "sizeof(linkDBLocalAddrDuringConnEst_t)",
    "encParams_t": "sizeof(encParams_t)",
    "gattClientInfo_t": "sizeof(gattClientInfo_t)",
    "gattServerInfo_t": "sizeof(gattServerInfo_t)",
    "gattCharCfg_t": "sizeof(gattCharCfg_t)",
    "smPairingParams_t": "sizeof(smPairingParams_t)",
    "smSecurityInfo_t": "sizeof(smSecurityInfo_t)",
    "smIdentityInfo_t": "sizeof(smIdentityInfo_t)",
    "smSigningInfo_t": "sizeof(smSigningInfo_t)",
    "smpPairingReq_t": "sizeof(smpPairingReq_t)",
    "smpPairingSCKeys_t": "sizeof(smpPairingSCKeys_t)",
    "smpPairingPublicKey_t": "sizeof(smpPairingPublicKey_t)",
    "gapAuthStateParams_t": "sizeof(gapAuthStateParams_t)",
    "gapPairingReq_t": "sizeof(gapPairingReq_t)",
    "gapBondCharCfg_t": "sizeof(gapBondCharCfg_t)",
    "gapBondStateNode_t": "sizeof(probe_gapBondStateNode_t)",
}

# The model cannot run without these; the rest are optional (the flash-only
# stack used by CC26X1 / CC2674 boards lacks some types, e.g. llConnExtParam_t).
REQUIRED_VALUES = ["MAX_NUM_BLE_CONNS", "MAX_NUM_PDU", "MAX_PDU_SIZE", "HEAPMGR_CONFIG",
                   "L2CAP_HDR_SIZE", "llConnState_t",
                   "gattCharCfg_t"]

PROBE_HEADER = r"""
#include <ti/devices/DeviceFamily.h>
#include DeviceFamily_constructPath(driverlib/rf_data_entry.h)
#include "bcomdef.h"
#include "ll_common.h"
#include "ll_config.h"
#include "ll_scheduler.h"
#include "rf_hal.h"
#include "linkdb_internal.h"
#include "gatt_internal.h"
#include "gattservapp.h"
#include "l2cap.h"
#include "l2cap_internal.h"
#include "gap.h"
#include "sm_internal.h"
#include "gap_internal.h"
#include "gapbondmgr.h"
#if __has_include("ti_ble_config.h")
#include "ti_ble_config.h"
#else
#include "ble_user_config.h"   /* projects that set the limits in their own .opt */
#endif

#ifdef GATT_NO_CLIENT
#define PROBE_GATT_NO_CLIENT 1
#else
#define PROBE_GATT_NO_CLIENT 0
#endif
#ifdef GAP_BOND_MGR
#define PROBE_GAP_BOND_MGR 1
#define PROBE_GAP_CHAR_CFG_MAX GAP_CHAR_CFG_MAX
#else
#define PROBE_GAP_BOND_MGR 0
#define PROBE_GAP_CHAR_CFG_MAX 0
#endif
/* Secure Connections is a runtime setting (ti_ble_config.c); assume it is on
   whenever the bond manager is built in, as it is in every example. */
#if defined(GAP_BOND_MGR)
#define PROBE_SC_ENABLED 1
#else
#define PROBE_SC_ENABLED 0
#endif

/* Mirror of the private gapBondStateNode_t in host/gapbondmgr.c. */
typedef struct probe_node { struct probe_node *pNext; gapPairingReq_t *pPairReq;
                            uint16_t connHandle; uint8_t addrType; uint8_t state; } probe_gapBondStateNode_t;

#define CM_VALUE(name, expr) const unsigned int cm__##name = (unsigned int)(expr);
"""

# Functions in application sources that set up per-connection state. Every
# heap allocation in them is counted as "connected" cost.
ADD_CONN_FUNC = re.compile(r"add\w*conn", re.IGNORECASE)
ALLOC_CALL = re.compile(r"\b(ICall_malloc|osal_mem_alloc|BLEAppUtil_malloc|ICall_mallocLimited)\s*\(")
FUNC_HEADER = re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*$")
# A GATT profile's CCCD table: one gattCharCfg_t per connection, one block per characteristic.
CCCD_ALLOC = re.compile(
    r"sizeof\s*\(\s*gattCharCfg_t\s*\)\s*\*\s*(MAX_NUM_BLE_CONNS|linkDBNumConns)"
    r"|(MAX_NUM_BLE_CONNS|linkDBNumConns)\s*\*\s*sizeof\s*\(\s*gattCharCfg_t\s*\)"
)
CCCD_ALLOC_SPLIT = re.compile(r"sizeof\s*\(\s*gattCharCfg_t\s*\)\s*\*\s*MAX_NUM_BLE_CONNS\s*;")


# ---------------------------------------------------------------- HIL calibration
#
# Measured 2026-12-08 on hardware with host_test (MAX_PDU_SIZE 255, MAX_NUM_PDU 5)
# by reading ICall_getHeapStats() over HCI; raw data in the ble_conn_memtest
# HIL workspace (hil/results/*.json, *.reserved.json).
#
#   idle heap used vs MAX_NUM_BLE_CONNS (8 / 4 / 1 builds, linear to +-1 B):
#     CC26X2R1  811 B/slot   CC1352P-2  815 B/slot
#     CC2652R7  811 B/slot   CC1354P10  787 B/slot
#   opening links 1..3 (as central and as peripheral):
#     first link 224 B, held until the last link drops; links 2 and 3: 0 B
#
# The sizeof()-based reserved items below account for 617 B (652 B on CC13x4)
# of the per-slot cost; the rest is allocated per slot inside the closed stack
# library and is added as a measured, unattributed item per device family.
# Opening a link allocates nothing per link: in particular the LL RX data queue
# the first-pass model charged per link (~1.1 KB) is not allocated on connect.

# DeviceFamily_ID -> (unattributed reserved bytes per slot, basis, measured on)
HIL_UNATTRIBUTED_PER_SLOT = {
    4:  (198, "measured", "CC1352P-2"),                     # DeviceFamily_CC13X2
    5:  (194, "measured", "CC26X2R1"),                      # DeviceFamily_CC26X2
    13: (194, "extrapolated", "CC26X2R1"),                  # DeviceFamily_CC13X2_CC26X2
    10: (198, "extrapolated", "CC1352P-2 (CC13X2)"),        # DeviceFamily_CC13X2X7
    11: (194, "measured", "CC2652R7"),                      # DeviceFamily_CC26X2X7
    14: (194, "extrapolated", "CC2652R7"),                  # DeviceFamily_CC13X2X7_CC26X2X7
    16: (135, "measured", "CC1354P10"),                     # DeviceFamily_CC13X4
    17: (135, "extrapolated", "CC1354P10 (CC13X4)"),        # DeviceFamily_CC26X4
    15: (135, "extrapolated", "CC1354P10 (CC13X4)"),        # DeviceFamily_CC13X4_CC26X4
}
HIL_FIRST_LINK = 224     # held while at least one link is up (all four boards)


@dataclass
class Item:
    bucket: str     # reserved | connected | first_link | transient | shared
    name: str
    bytes: int      # heap bytes per connection, block overhead included
    basis: str      # source | inferred | assumed | measured | extrapolated
    note: str = ""


@dataclass
class Result:
    board: str
    example: str
    rtos: str
    path: str
    status: str = "ok"
    error: str = ""
    config: dict = field(default_factory=dict)
    items: list[Item] = field(default_factory=list)
    # What this result was computed from, to tell whether two results (e.g. a
    # hardware measurement and today's build) describe the same code.
    provenance: dict = field(default_factory=dict)

    def total(self, bucket: str) -> int:
        return sum(i.bytes for i in self.items if i.bucket == bucket)

    def summary(self) -> dict:
        r, c = self.total("reserved"), self.total("connected")
        return {
            "reserved_per_slot": r,
            "connected": c,
            "steady_per_connection": r + c,
            "first_link": self.total("first_link"),
            "transient_peak": self.total("transient"),
            "shared_tx_pool": self.total("shared"),
            "reserved_all_slots": r * self.config.get("max_conns", 0),
        }


# ---------------------------------------------------------------- heap model

def block(n: int, heapmgr: int) -> int:
    """Heap bytes consumed by one allocation of n bytes."""
    if n <= 0:
        return 0
    kind = heapmgr & 0x7F
    if kind == 0:    # rtos_heaposal.h: 4-byte header, 4-byte granularity
        return (n + 4 + 3) & ~3
    if kind == 1:    # rtos_heapmem.h: custom 4-byte header on HeapMem (8-byte blocks)
        return (n + 4 + 7) & ~7
    # rtos_heaptrack.h: HEAPMGR_OVERHEAD = 24 + 4 + 4, 8-byte blocks
    return (n + 32 + 7) & ~7


def array_share(elem: int, count: int, heapmgr: int) -> int:
    """Per-slot share of one block holding `count` elements."""
    if count <= 0:
        return 0
    return -(-block(elem * count, heapmgr) // count)


def model(cfg: dict, sz: dict, app_allocs: list[tuple[str, int]], cccds: list[str]) -> list[Item]:
    h = cfg["heapmgr"]
    n = cfg["max_conns"]
    mtu = cfg["att_mtu"]
    sz = {**dict.fromkeys(PROBE_VALUES, 0), **sz}   # a type this stack lacks costs nothing
    items: list[Item] = []

    def add(bucket, name, nbytes, basis, note=""):
        if nbytes:
            items.append(Item(bucket, name, nbytes, basis, note))

    # Controller: llDynamicAlloc() sizes these from maxNumConns at start-up.
    add("reserved", "LL connection state (llConnState_t)", array_share(sz["llConnState_t"], n, h), "inferred",
        "llConns.llConnection[] in ll_common.h; one array for all slots")
    add("reserved", "LL connection extra params (llConnExtParam_t)", array_share(sz["llConnExtParam_t"], n, h),
        "inferred", "llConnsParam_t.llConnExtParamEntry[]")
    add("reserved", "LL scheduler task (taskInfo_t)", array_share(sz["taskInfo_t"], n, h), "inferred",
        "llConnState_t.llTask")

    # Per-slot allocations inside the stack library that no header explains:
    # the measured per-slot cost minus the sizeof()-based items above.
    fam = cfg.get("device_family_id")
    if fam in HIL_UNATTRIBUTED_PER_SLOT:
        extra, basis, board = HIL_UNATTRIBUTED_PER_SLOT[fam]
        add("reserved", "stack library, unattributed per-slot allocations", extra, basis,
            f"HIL: measured per-slot heap minus the sizeof() items above, on {board} host_test")

    # The LL RX data queue is NOT allocated per link: HIL showed links 2 and 3
    # cost 0 B. One block is taken while any link is up, freed with the last.
    add("first_link", "held while any link is up (first link only)", HIL_FIRST_LINK, "measured",
        "HIL: 224 B on all four boards, central and peripheral; freed when the last link drops")

    # Host link database: linkDB_Init() allocates linkDBNumConns (= MAX_NUM_BLE_CONNS) entries.
    for t in ("linkDBItem_t", "linkDBExtraItem_t", "linkDBLocalAddrDuringConnEst_t"):
        add("reserved", f"linkDB ({t})", array_share(sz[t], n, h), "inferred", "linkDBNumConns in icall_api_lite.c")

    add("reserved", "GATT server info (gattServerInfo_t)", array_share(sz["gattServerInfo_t"], n, h), "inferred",
        "one per link for indication confirmations")
    if not cfg["gatt_no_client"]:
        add("reserved", "GATT client info (gattClientInfo_t)", array_share(sz["gattClientInfo_t"], n, h), "inferred",
            "one per link; dropped by GATT_NO_CLIENT")

    # Profiles: one gattCharCfg_t per connection per notifying characteristic.
    for where in cccds:
        add("reserved", f"CCCD table in {where}", array_share(sz["gattCharCfg_t"], n, h), "source",
            "ICall_malloc(sizeof(gattCharCfg_t) * MAX_NUM_BLE_CONNS)")

    # Application allocations in its add-connection function.
    for desc, size in app_allocs:
        add("connected", f"app: {desc}", block(size, h), "source", "allocated in the app's add-connection function")

    add("connected", "LTK/encryption params (encParams_t)", block(sz["encParams_t"], h), "inferred",
        "linkDBItem_t.pEncParams, held while the link is encrypted")

    # Pairing: SM state plus key structures, and the bond manager's queue node.
    # (pSecReqs points into gapAuthStateParams_t.secReqs, so smLinkSecurityReq_t is not counted twice.)
    pairing = [
        ("smPairingParams_t", 1), ("smpPairingReq_t", 1),
        ("smSecurityInfo_t", 2), ("smIdentityInfo_t", 1), ("smSigningInfo_t", 1),
        ("gapAuthStateParams_t", 1),
    ]
    if cfg["sc"]:
        pairing += [("smpPairingSCKeys_t", 1), ("smpPairingPublicKey_t", 1)]
    pair_bytes = sum(k * block(sz[t], h) for t, k in pairing)
    add("transient", "pairing: SM state and keys", pair_bytes, "inferred",
        ", ".join(f"{k}x {t}" for t, k in pairing))
    if cfg["bond_mgr"]:
        bm = (block(sz["gapBondStateNode_t"], h) + block(sz["gapPairingReq_t"], h)
              + block(sz["gapBondCharCfg_t"] * cfg["char_cfg_max"], h))
        add("transient", "pairing: bond manager queue node and CCCD save", bm, "source",
            "gapBondMgrQueuePairing() and gapBondCharCfg_t[GAP_CHAR_CFG_MAX] in host/gapbondmgr.c")

    # One full ATT PDU in flight (L2CAP reassembly / GATT message) per link.
    add("transient", f"one full-MTU ATT message (MTU {mtu})", block(mtu + sz["L2CAP_HDR_SIZE"], h), "assumed",
        "L2CAP reassembles an incoming PDU into one buffer before ATT sees it")

    # Shared LL TX pool: the formula ble_user_config.h checks against HEAPMGR_SIZE.
    tx = ((cfg["max_pdu_size"] // 27) + 1) * cfg["max_num_pdu"] * (27 + 14)
    add("shared", f"LL TX PDU pool ({cfg['max_num_pdu']} x {cfg['max_pdu_size']} B)", tx, "source",
        "worst case from the heap check in icall/inc/ble_user_config.h; shared by all links")
    return items


# ---------------------------------------------------------------- tooling

def find_tool(env: str, arg: str | None, pattern: str, leaf: str) -> Path:
    if arg:
        return Path(arg)
    if os.environ.get(env):
        return Path(os.environ[env])
    found = sorted(glob.glob(str(Path.home() / "ti" / pattern / leaf)))
    if not found:
        sys.exit(f"error: set {env} (or pass it as an option): no {pattern}/{leaf} under ~/ti")
    p = Path(found[-1])
    return p.parent.parent if leaf.startswith("bin/") else p


def sdk_version(sdk: Path) -> str:
    """'simplelink_cc13xx_cc26xx_sdk 8.33.00.16' from the SDK's product.json."""
    try:
        d = json.loads((sdk / ".metadata" / "product.json").read_text())
        return f"{d['name']} {d['version']}"
    except Exception:
        return ""


def source_tree(example_dir: Path) -> str:
    """Git tree hash of the example's directory (the same in any clone of the
    same content), with '+dirty' if it has uncommitted changes."""
    git = lambda *a: subprocess.run(["git", "-C", str(example_dir), *a], capture_output=True, text=True)
    r = git("rev-parse", "HEAD:./")
    if r.returncode != 0:
        return ""
    dirty = git("status", "--porcelain", "--", ".").stdout.strip()
    return r.stdout.strip() + ("+dirty" if dirty else "")


def tool_versions(tools: dict) -> dict:
    out = {}
    r = subprocess.run([str(Path(tools["ticlang"]) / "bin" / "tiarmclang"), "--version"], capture_output=True, text=True)
    m = re.search(r"\bv?(\d+\.\d+\.\d+(?:\.\w+)?)", r.stdout)
    out["ticlang"] = m.group(1) if m else ""
    m = re.search(r"sysconfig_(\d+\.\d+\.\d+)", str(tools["sysconfig"]))
    if not m:
        r = subprocess.run([str(tools["sysconfig"]), "--version"], capture_output=True, text=True)
        m = re.search(r"(\d+\.\d+\.\d+)", r.stdout)
    out["sysconfig"] = m.group(1) if m else ""
    return out


def make_vars(proj: Path, tools: dict, names: list[str]) -> dict[str, str]:
    """Expand make variables of a project makefile."""
    with tempfile.NamedTemporaryFile("w", suffix=".mk", delete=False) as fh:
        for v in names:
            fh.write(f"print-{v}:\n\t@echo '{v}=$({v})'\n")
        extra = fh.name
    try:
        out = subprocess.run(
            ["make", "-s", "-C", str(proj), "-f", "makefile", "-f", extra, *(f"print-{v}" for v in names),
             f"SYSCONFIG_TOOL={tools['sysconfig']}", f"TICLANG_ARMCOMPILER={tools['ticlang']}"],
            capture_output=True, text=True, check=True).stdout
    finally:
        os.unlink(extra)
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def compile_values(cc: Path, cflags: list[str], cwd: Path, header: str, values: dict[str, str],
                   out_dir: Path, stem: str) -> tuple[dict[str, int], list[str]]:
    """Compile `header` plus one constant per value and read the constants back.

    A value whose line fails to compile (a type this stack variant lacks, say)
    is dropped and the probe retried; the dropped names are returned.
    """
    c, s = out_dir / f"{stem}.c", out_dir / f"{stem}.s"
    values, dropped = dict(values), []
    first = header.count("\n") + 1
    for _ in range(len(values) + 1):
        names = list(values)
        c.write_text(header + "".join(f"CM_VALUE({k}, {e})\n" for k, e in values.items()))
        r = subprocess.run([str(cc), *cflags, "-w", "-S", "-o", str(s), str(c)], cwd=cwd,
                           capture_output=True, text=True)
        if r.returncode == 0:
            break
        bad = {int(m) for m in re.findall(rf"^{re.escape(str(c))}:(\d+):\d+: error", r.stderr, re.M)}
        bad = {names[l - first] for l in bad if 0 <= l - first < len(names)}
        if not bad:
            errs = [l for l in r.stderr.splitlines() if "error" in l]
            raise RuntimeError(f"probe compile failed: {'; '.join(errs[:3]) or r.stderr[-300:]}")
        dropped += sorted(bad)
        for k in bad:
            del values[k]
    else:
        raise RuntimeError("probe compile failed")
    vals, name = {}, None
    for line in s.read_text().splitlines():
        m = re.match(r"^cm__(\w+):", line)
        if m:
            name = m.group(1)
            continue
        m = re.match(r"^\s*\.(long|word|int)\s+(\S+)", line)
        if name and m:
            vals[name] = int(m.group(2), 0)
            name = None
    return vals, dropped


def project_sources(makefile: Path, sdk: Path, gen: Path) -> list[Path]:
    text = makefile.read_text(errors="replace")
    srcs = []
    for m in re.finditer(r"^\S+\.obj:\s*(\S+\.c)\b", text, re.M):
        p = m.group(1).replace(f"$({LPF2_SDK_VAR})", str(sdk))
        srcs.append((makefile.parent / p).resolve())
    srcs += sorted(gen.glob("*.c"))
    return [p for p in srcs if p.is_file()]


def call_args(text: str, start: int) -> str:
    """Text between the '(' at `start` and its matching ')'."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return ""


def functions(text: str):
    """Yield (name, body) for top-level C function definitions (brace matching)."""
    lines = text.splitlines(keepends=True)
    offs = [0]
    for l in lines:
        offs.append(offs[-1] + len(l))
    i = 0
    while i < len(lines):
        m = FUNC_HEADER.match(lines[i])
        if m and not lines[i].lstrip().startswith(("#", "//", "*", "return", "else", "if", "while", "for")):
            brace = text.find("{", offs[i])
            semi = text.find(";", offs[i])
            if brace != -1 and (semi == -1 or brace < semi):
                depth, j = 0, brace
                while j < len(text):
                    if text[j] == "{":
                        depth += 1
                    elif text[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                yield m.group(1), text[brace:j + 1]
                i = next((k for k in range(i, len(lines)) if offs[k + 1] > j), len(lines))
        i += 1


def scan_sources(srcs: list[Path], sdk: Path):
    """Find per-connection CCCD tables and add-connection allocations."""
    cccds, allocs = [], []
    for src in srcs:
        text = src.read_text(errors="replace")
        rel = src.relative_to(sdk / "source") if sdk / "source" in src.parents else Path(src.name)
        n = len(CCCD_ALLOC.findall(text))
        if not n:
            # e.g. `allocSize = sizeof(gattCharCfg_t) * MAX_NUM_BLE_CONNS;` then ICall_malloc(allocSize)
            n = len(CCCD_ALLOC_SPLIT.findall(text))
        cccds += [str(rel)] * n
        for fname, body in functions(text):
            if not ADD_CONN_FUNC.search(fname):
                continue
            for m in ALLOC_CALL.finditer(body):
                expr = " ".join(call_args(body, m.end() - 1).split())
                if expr:
                    allocs.append((src, fname, expr))
    return cccds, allocs


# ---------------------------------------------------------------- per project

def estimate(proj: Path, tools: dict, work: Path) -> Result:
    parts = proj.parts
    res = Result(board=parts[-5], example=parts[-3], rtos=parts[-2], path=proj.as_posix())
    try:
        mk = (proj / "makefile").read_text(errors="replace")
        if LPF2_SDK_VAR not in mk:
            res.status, res.error = "skipped", "not an LPF2 (cc13xx_cc26xx_sdk) project"
            return res
        if "ble5stack/microstack" in mk:
            res.status, res.error = "skipped", "micro BLE stack (connection monitor), not a full BLE5-Stack link"
            return res
        v = make_vars(proj, tools, ["CFLAGS", LPF2_SDK_VAR])
        sdk = Path(v[LPF2_SDK_VAR])
        res.provenance = {"sdk": sdk_version(sdk), "source_tree": source_tree(proj.parents[1]),
                          "tools": tools.get("versions", {})}
        syscfg = next(iter(re.findall(r"^syscfg:\s*(\S+\.syscfg)", mk, re.M)), None)
        if not syscfg:
            raise RuntimeError("no syscfg rule in makefile")

        gen = work / f"{res.board}__{res.example}__{res.rtos}"
        gen.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(tools["sysconfig"]), "--compiler", "ticlang", "--product",
                        str(sdk / ".metadata" / "product.json"), "--output", str(gen), syscfg],
                       cwd=proj, capture_output=True, text=True, check=True)

        # Point the generated-file references at the temporary output.
        cflags = []
        for f in shlex.split(v["CFLAGS"]):
            if f.startswith("@") and Path(f[1:]).parent == proj.resolve():
                f = "@" + str(gen / Path(f[1:]).name)
            elif f == "-I.":
                f = f"-I{gen}"
            cflags.append(f)
        cc = Path(tools["ticlang"]) / "bin" / "tiarmclang"

        sz, dropped = compile_values(cc, cflags, proj, PROBE_HEADER, PROBE_VALUES, gen, "probe")
        missing = [k for k in REQUIRED_VALUES if k not in sz]
        if missing:
            raise RuntimeError(f"probe could not read {', '.join(missing)}")
        if sz["MAX_NUM_BLE_CONNS"] == 0:
            res.status, res.error = "skipped", "MAX_NUM_BLE_CONNS is 0 (no connections)"
            return res

        cccds, raw_allocs = scan_sources(project_sources(proj / "makefile", sdk, gen), sdk)
        app_allocs = []
        by_src: dict[Path, list] = {}
        for src, fname, expr in raw_allocs:
            by_src.setdefault(src, []).append((fname, expr))
        for k, (src, entries) in enumerate(by_src.items()):
            header = f'#include "{src}"\n#define CM_VALUE(name, expr) const unsigned int cm__##name = (unsigned int)(expr);\n'
            try:
                vals, bad = compile_values(cc, cflags, proj, header, {f"a{i}": e for i, (_, e) in enumerate(entries)},
                                           gen, f"app{k}")
            except RuntimeError as e:
                res.error += f"could not size allocations in {src.name}: {e}. "
                continue
            for i, (fname, expr) in enumerate(entries):
                if f"a{i}" in vals:
                    app_allocs.append((f"{fname}(): {expr}", vals[f"a{i}"]))
                else:
                    res.error += f"could not size {fname}(): {expr}. "

        res.config = {
            "max_conns": sz["MAX_NUM_BLE_CONNS"],
            "max_num_pdu": sz["MAX_NUM_PDU"],
            "max_pdu_size": sz["MAX_PDU_SIZE"],
            "att_mtu": sz["MAX_PDU_SIZE"] - 4,
            "heapmgr": sz["HEAPMGR_CONFIG"],
            "gatt_no_client": bool(sz.get("GATT_NO_CLIENT")),
            "bond_mgr": bool(sz.get("GAP_BOND_MGR")),
            "char_cfg_max": sz.get("GAP_CHAR_CFG_MAX", 0),
            "sc": bool(sz.get("SC_ENABLED")),
            "device_family_id": sz.get("DEVICE_FAMILY_ID"),
            "sizes": {k: sz[k] for k in PROBE_VALUES if k[0].islower() and k in sz},
            "not_in_this_stack": dropped,
        }
        res.items = model(res.config, sz, app_allocs, cccds)
    except subprocess.CalledProcessError as e:
        res.status, res.error = "failed", f"{' '.join(map(str, e.cmd[:2]))}: {(e.stderr or '').strip()[-300:]}"
    except Exception as e:  # report and carry on with the other projects
        res.status, res.error = "failed", str(e)
    return res


def discover(paths: list[Path]) -> list[Path]:
    projs = set()
    for p in paths:
        p = p.resolve()
        if (p / "makefile").is_file() and p.name == "ticlang":
            projs.add(p)
        projs.update(m.parent for m in p.glob("**/ticlang/makefile"))
    return sorted(projs)


# ---------------------------------------------------------------- output

def text_report(results: list[Result], verbose: bool) -> str:
    out = []
    for r in results:
        head = f"{r.board} / {r.example} / {r.rtos}"
        if r.status != "ok":
            out.append(f"{head}: {r.status}: {r.error}")
            continue
        c, s = r.config, r.summary()
        out.append(f"{head}")
        out.append(f"  maxConnNum={c['max_conns']}  PDUs={c['max_num_pdu']}x{c['max_pdu_size']}B  "
                   f"ATT_MTU={c['att_mtu']}  heap=HEAPMGR_CONFIG 0x{c['heapmgr']:x}")
        out.append(f"  reserved per slot        {s['reserved_per_slot']:6d} B   "
                   f"(x{c['max_conns']} slots = {s['reserved_all_slots']} B, held even when idle)")
        out.append(f"  allocated per link       {s['connected']:6d} B")
        out.append(f"  steady cost of one link  {s['steady_per_connection']:6d} B   "
                   f"(+{s['first_link']} B once while any link is up)")
        out.append(f"  transient peak per link  {s['transient_peak']:6d} B   (pairing, full-MTU message)")
        out.append(f"  shared TX pool           {s['shared_tx_pool']:6d} B   (all links)")
        if verbose:
            for i in r.items:
                out.append(f"    {i.bucket:9s} {i.bytes:6d}  {i.name}  [{i.basis}]")
        if c.get("device_family_id") not in HIL_UNATTRIBUTED_PER_SLOT:
            out.append("  warning: no HIL data for this device family; reserved per slot is the "
                       "sizeof() model only and was ~135-198 B low on measured families")
        if r.error:
            out.append(f"  warning: {r.error}")
        out.append("")
    return "\n".join(out)


def markdown_report(results: list[Result]) -> str:
    rows = [
        "| Board | Example | RTOS | Max conns | Reserved / slot | Per link | **Steady / link** | First link | "
        "Transient | TX pool |",
        "|---|---|---|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for r in results:
        if r.status != "ok":
            rows.append(f"| {r.board} | {r.example} | {r.rtos} | {r.status} | | | | | | |")
            continue
        s = r.summary()
        rows.append(f"| {r.board} | {r.example} | {r.rtos} | {r.config['max_conns']} | {s['reserved_per_slot']} | "
                    f"{s['connected']} | **{s['steady_per_connection']}** | {s['first_link']} | "
                    f"{s['transient_peak']} | "
                    f"{s['shared_tx_pool']} |")
    return ("## Estimated heap cost per BLE connection (bytes)\n\n"
            "Model from SysConfig output and target `sizeof`s, calibrated against hardware "
            "(host_test on CC26X2R1, CC1352P-2, CC2652R7, CC1354P10). Reserved bytes are taken at "
            "start-up for every MAX_NUM_BLE_CONNS slot.\n\n"
            + "\n".join(rows) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", type=Path, help="project directories, or any parents of them")
    ap.add_argument("--ticlang", help="TI Arm Clang install dir (default: $TICLANG_ARMCOMPILER)")
    ap.add_argument("--sysconfig", help="sysconfig_cli.sh (default: $SYSCONFIG_TOOL)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("-v", "--verbose", action="store_true", help="list every line item")
    ap.add_argument("--json", type=Path, help="write full results as JSON")
    ap.add_argument("--markdown", type=Path, help="write a Markdown summary table")
    args = ap.parse_args()

    tools = {
        "ticlang": find_tool("TICLANG_ARMCOMPILER", args.ticlang, "ti-cgt-armllvm_*", "bin/tiarmclang"),
        "sysconfig": find_tool("SYSCONFIG_TOOL", args.sysconfig, "sysconfig_*", "sysconfig_cli.sh"),
    }
    tools["versions"] = tool_versions(tools)
    projects = discover(args.paths)
    if not projects:
        sys.exit("error: no */ticlang/makefile projects found")

    with tempfile.TemporaryDirectory(prefix="conn_heap_") as work, cf.ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda p: estimate(p, tools, Path(work)), projects))

    print(text_report(results, args.verbose))
    if args.json:
        args.json.write_text(json.dumps(
            [{**asdict(r), "summary": r.summary() if r.status == "ok" else None} for r in results], indent=2))
    if args.markdown:
        args.markdown.write_text(markdown_report(results))
    return 1 if any(r.status == "failed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
