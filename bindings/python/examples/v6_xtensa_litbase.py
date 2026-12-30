#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: Xtensa LITBASE configuration via CS_OPT_LITBASE."""

import capstone as cs

# Two Xtensa L32R instructions
XTENSA_L32R = b"\x11\x00\x00\x11\xff\xff"


def show(md: cs.Cs, label: str) -> None:
    print(f"=== {label} ===")
    for insn in md.disasm(XTENSA_L32R, 0x100000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_XTENSA) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("Xtensa non-diet build required.")
        return

    md = cs.Cs(cs.CS_ARCH_XTENSA, cs.CS_MODE_XTENSA_ESP32)
    show(md, "Default LITBASE = 0 (PC-relative L32R)")

    md.option(cs.CS_OPT_LITBASE, 0xFFFFF001)
    show(md, "Custom LITBASE = 0xfffff001 (LITBASE-relative)")

    md.option(cs.CS_OPT_LITBASE, 0)
    show(md, "Reset LITBASE = 0")


if __name__ == "__main__":
    main()
