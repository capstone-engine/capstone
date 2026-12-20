#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Streaming disassembly with Cs.disasm_iter() and runtime mode switching."""

import capstone as cs

ARM_CODE = b"\x04\xe0\x2d\xe5\x00\x00\xa0\xe3"
THUMB_CODE = b"\x70\x47\xeb\x46\x83\xb0\xc9\x68"


def show_iter(md: cs.Cs, label: str, code: bytes, addr: int) -> None:
    print(f"=== {label} ===")
    for address, size, mnemonic, op_str in md.disasm_iter(code, addr):
        print(f"  0x{address:x} ({size} bytes):\t{mnemonic}\t{op_str}")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_ARM) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("ARM non-diet build required.")
        return

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    show_iter(md, "ARM32 mode", ARM_CODE, 0x1000)

    md.mode = cs.CS_MODE_THUMB
    show_iter(md, "Thumb mode (runtime switch)", THUMB_CODE, 0x2000)


if __name__ == "__main__":
    main()
