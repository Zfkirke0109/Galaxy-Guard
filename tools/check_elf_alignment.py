"""Check that Android shared libraries load on 16 KiB-page devices. Python 3.10+, standard library.

Every PT_LOAD segment must have p_align >= 16384, and its file offset and virtual address must agree modulo that
alignment. This reads the ELF64 program headers directly, so it needs no NDK tools.

    python3 tools/check_elf_alignment.py path/to/libfoo.so [...]
"""
import argparse
import json
import struct
import sys
from pathlib import Path

PAGE = 16 * 1024
PT_LOAD = 1
MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64"}


def check(path):
    return check_bytes(Path(path).read_bytes(), path)


def check_bytes(data, path):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path} is not a little-endian ELF64 file")
    machine = struct.unpack_from("<H", data, 18)[0]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize != 56 or phoff + phnum * phentsize > len(data):
        raise ValueError(f"{path} has unreadable program headers")
    loads = []
    for index in range(phnum):
        p_type, _flags, offset, vaddr, _paddr, _filesz, _memsz, align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * phentsize)
        if p_type == PT_LOAD:
            loads.append((offset, vaddr, align))
    if not loads:
        raise ValueError(f"{path} has no loadable segments")
    ok = all(align >= PAGE and offset % align == vaddr % align for offset, vaddr, align in loads)
    return {"file": str(path), "machine": MACHINES.get(machine, str(machine)), "loads": len(loads),
            "min_align": min(align for _, _, align in loads), "bytes": len(data), "ok": ok}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("libraries", nargs="+", type=Path)
    args = parser.parse_args(argv)
    results = [check(path) for path in args.libraries]
    for result in results:
        print(json.dumps(result, sort_keys=True))
    return 0 if all(result["ok"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
