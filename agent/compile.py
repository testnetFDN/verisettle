"""Compile MandateRegistry.sol with py-solc-x and emit ABI + bytecode."""

from __future__ import annotations

import json
import os
import sys

import solcx

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "contracts", "MandateRegistry.sol")
OUT = os.path.join(ROOT, "build")
SOLC_VERSION = "0.8.24"


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    try:
        solcx.set_solc_version(SOLC_VERSION)
    except Exception:
        print(f"[solc] installing solc {SOLC_VERSION} ...")
        solcx.install_solc(SOLC_VERSION)
        solcx.set_solc_version(SOLC_VERSION)

    compiled = solcx.compile_files(
        [SRC],
        output_values=["abi", "bin"],
        base_path=ROOT,
        solc_version=SOLC_VERSION,
    )
    key = [k for k in compiled if k.endswith("MandateRegistry.sol:MandateRegistry")][0]
    art = compiled[key]
    with open(os.path.join(OUT, "MandateRegistry.abi"), "w") as f:
        json.dump(art["abi"], f, indent=2)
    with open(os.path.join(OUT, "MandateRegistry.bin"), "w") as f:
        f.write(art["bin"])
    print(f"[compile] ok -> {OUT}/MandateRegistry.{{abi,bin}}")
    print(f"[compile] bytecode {len(art['bin'])//2} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
