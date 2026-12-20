#!/usr/bin/env python3
"""elf_needed.py [--versions] FILE: print the DT_NEEDED entries of a 64-bit little-endian ELF, one per line.

--versions: print the symbol versions it requires instead (DT_VERNEED, e.g. GLIBC_2.34), one per line, sorted and
unique: what `objdump -T` would show as the GLIBC_* floor of the binary.

Pure Python (no binutils): a minimal daemon host has no objdump (m8). Exit 2 when FILE is not such an
ELF; a static binary prints nothing.
"""
import struct
import sys

PT_LOAD, PT_DYNAMIC, DT_NULL, DT_NEEDED, DT_STRTAB = 1, 2, 0, 1, 5
DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF


def needed(data):
    return _dynamic(data)[0]


def versions(data):
    """The version names of DT_VERNEED (Elf64_Verneed / Elf64_Vernaux chains), sorted and unique."""
    return _dynamic(data)[1]


def _dynamic(data):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF")
    (e_phoff,) = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads, dyn = [], None
    for i in range(e_phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn = (p_offset, p_filesz)
    if dyn is None:
        return [], []

    def off(vaddr):  # virtual address -> file offset, through the PT_LOAD that maps it
        for v, o, n in loads:
            if v <= vaddr < v + n:
                return o + vaddr - v
        raise ValueError(f"address {vaddr:#x} is in no PT_LOAD segment")

    entries, strtab, verneed, vernum = [], None, None, 0
    for i in range(dyn[1] // 16):
        tag, val = struct.unpack_from("<qQ", data, dyn[0] + 16 * i)
        if tag == DT_NULL:
            break
        if tag == DT_NEEDED:
            entries.append(val)
        elif tag == DT_STRTAB:
            strtab = off(val)
        elif tag == DT_VERNEED:
            verneed = off(val)
        elif tag == DT_VERNEEDNUM:
            vernum = val
    if (entries or verneed is not None) and strtab is None:
        raise ValueError("DT_NEEDED / DT_VERNEED without DT_STRTAB")

    def string(v):
        return data[strtab + v : data.index(b"\0", strtab + v)].decode()

    names = set()
    at = verneed
    for _ in range(vernum if verneed is not None else 0):
        # Elf64_Verneed: vn_version u16, vn_cnt u16, vn_file u32, vn_aux u32, vn_next u32
        _ver, cnt, _file, aux, nxt = struct.unpack_from("<HHIII", data, at)
        a = at + aux
        for _ in range(cnt):
            # Elf64_Vernaux: vna_hash u32, vna_flags u16, vna_other u16, vna_name u32, vna_next u32
            _hash, _flags, _other, name, anext = struct.unpack_from("<IHHII", data, a)
            names.add(string(name))
            if not anext:
                break
            a += anext
        if not nxt:
            break
        at += nxt
    return [string(v) for v in entries], sorted(names)


def main():
    args = sys.argv[1:]
    want_versions = bool(args) and args[0] == "--versions"
    if want_versions:
        args = args[1:]
    if len(args) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        with open(args[0], "rb") as f:
            data = f.read()
        out = versions(data) if want_versions else needed(data)
    except (OSError, ValueError, IndexError, struct.error, UnicodeDecodeError) as e:
        print(f"elf_needed.py: {args[0]}: {e}", file=sys.stderr)
        return 2
    for line in out:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
