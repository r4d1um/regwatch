#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read the sample hives with regipy, an independent regf parser, and compare
them with expected.json written by tools/samplehives. Run in CI:

    go run ./tools/samplehives -out /tmp/hives
    python3 tools/crosscheck.py /tmp/hives
"""
import json
import sys
from pathlib import Path

from regipy.registry import RegistryHive

GREEN, RED, DIM, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def to_bytes(value, vtype):
    """regipy decodes values; turn them back into raw bytes for comparison."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if vtype in ("REG_SZ", "REG_EXPAND_SZ"):
        return (value + "\0").encode("utf-16-le")
    if vtype == "REG_MULTI_SZ":
        return "".join(s + "\0" for s in value).encode("utf-16-le") + b"\0\0"
    if vtype == "REG_DWORD":
        return int(value).to_bytes(4, "little")
    if vtype == "REG_QWORD":
        return int(value).to_bytes(8, "little")
    if isinstance(value, str):  # regipy renders some binary data as hex text
        return bytes.fromhex(value)
    raise TypeError(f"cannot convert {vtype} {value!r}")


def read(path):
    hive = RegistryHive(str(path))
    found = set()
    for sk in hive.recurse_subkeys(as_json=False):
        parts = sk.path.strip("\\").split("\\")
        key = "\\".join(parts)
        found.add((key, None, None, None))
        for v in sk.values or []:
            raw = to_bytes(v.value, v.value_type)
            name = "" if v.name == "(default)" else v.name
            found.add((key, name, v.value_type, raw.hex()))
    return found


TYPES = {1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}


def main():
    root = Path(sys.argv[1])
    expected = json.loads((root / "expected.json").read_text())
    failed = 0
    for name, entries in sorted(expected.items()):
        want = set()
        for e in entries:
            if e["key"] == "":
                continue  # regipy does not list the root key itself
            if e["value"] == "" and e["type"] == 0 and e["data"] == "":
                want.add((e["key"], None, None, None))
            else:
                want.add((e["key"], e["value"], TYPES[e["type"]], e["data"]))
        got = {g for g in read(root / name) if g[0] != ""}
        if got == want:
            print(f"  {GREEN}[ OK ]{RESET} {name:<22} {DIM}{len(want)} keys+values match{RESET}")
        else:
            failed += 1
            print(f"  {RED}[FAIL]{RESET} {name}")
            for x in sorted(want - got, key=str)[:10]:
                print(f"         missing {x}")
            for x in sorted(got - want, key=str)[:10]:
                print(f"         extra   {x}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
