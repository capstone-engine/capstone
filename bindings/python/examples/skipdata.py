#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Handling embedded data inside code buffers with skipdata and custom callbacks."""

import capstone as cs

# x86-64: invalid 2-byte data followed by "mov eax, 1; ret"
MIXED_CODE = b"\xff\xff\xb8\x01\x00\x00\x00\xc3"


def skip_two_bytes(code: bytes, size: int, offset: int, user_data: int) -> int:
    remaining = size - offset
    return user_data if remaining >= user_data else remaining


def show(md: cs.Cs, label: str) -> None:
    print(f"=== {label} ===")
    for insn in md.disasm(MIXED_CODE, 0x1000):
        print(f"  0x{insn.address:x} (id={insn.id}):\t{insn.mnemonic}\t{insn.op_str}")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_X86) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("X86 non-diet build required.")
        return

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.skipdata = True
    show(md, "Default SKIPDATA (.byte, 1 byte at a time)")

    md.skipdata_setup = ("dw", skip_two_bytes, 2)
    show(md, "Custom SKIPDATA (dw, 2-byte callback)")


if __name__ == "__main__":
    main()
