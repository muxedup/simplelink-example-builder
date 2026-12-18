#!/usr/bin/env python3
"""Plan the build matrix for a checkout of TI's ble5stack examples repo.

An SDK gets a build job when at least one board makefile under
examples/rtos/ references that SDK's *_INSTALL_DIR variable. The SDK commit
is the one the examples repo pins as a submodule (gitlink), so each examples
commit is built against exactly the SDK it was released with.

Prints `matrix=<json>` for $GITHUB_OUTPUT. Only the standard library is used.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_examples import SDK_VARS  # noqa: E402

TICLANG_DL = ("https://dr-download.ti.com/software-development/ide-configuration-compiler-or-debugger/"
              "MD-ayxs93eZNN/{v}/ti_cgt_armllvm_{v}_linux-x64_installer.bin")

# Submodule path in the examples repo -> public SDK repo, display label and
# the TI Arm Clang version the SDK is built against. Each SDK pins its own
# compiler: its prebuilt libraries are LTO bitcode, which an older compiler's
# linker cannot read. Take the version from the SDK's release notes
# ("Dependencies") or the ARM_LLVM_INSTALL_DIR / TICLANG_ARMCOMPILER default
# in its imports.mak.
SDKS = {
    "cc13xx_cc26xx_sdk": {
        "label": "LPF2",
        "url": "https://github.com/TexasInstruments/simplelink-lowpower-f2-sdk.git",
        "toolchains": ["ticlang"],
        "ticlang": "3.2.2.LTS",
    },
    "simplelink-lowpower-f3-sdk": {
        "label": "LPF3",
        "url": "https://github.com/TexasInstruments/simplelink-lowpower-f3-sdk.git",
        "toolchains": ["ticlang"],
        "ticlang": "5.1.1.LTS",
    },
}


def gitlink(repo: Path, path: str) -> str | None:
    out = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "HEAD", path],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    # "<mode> commit <sha>\t<path>"
    return out[2] if len(out) >= 3 and out[1] == "commit" else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="checkout of the examples repo")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    makefiles = sorted((repo / "examples" / "rtos").glob("*/makefile"))

    matrix = []
    for sdk, info in SDKS.items():
        var = SDK_VARS[sdk]
        boards = [m.parent.name for m in makefiles if var in m.read_text(errors="replace")]
        if not boards:
            print(f"{info['label']}: no boards, skipped", file=sys.stderr)
            continue
        sha = gitlink(repo, sdk)
        if not sha:
            print(f"error: {len(boards)} board(s) use {sdk}, but the repo pins no {sdk} submodule",
                  file=sys.stderr)
            return 1
        ticlang = info["ticlang"]
        print(f"{info['label']}: {len(boards)} board(s), {sdk} @ {sha[:10]}, TI Clang {ticlang}",
              file=sys.stderr)
        for tc in info["toolchains"]:
            matrix.append({"label": info["label"], "sdk": sdk, "sdk_url": info["url"],
                           "sdk_sha": sha, "toolchain": tc,
                           "ticlang_version": ticlang,
                           "ticlang_url": TICLANG_DL.format(v=ticlang)})

    if not matrix:
        print("error: no boards found for any known SDK", file=sys.stderr)
        return 1
    print(f"matrix={json.dumps(matrix, separators=(',', ':'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
