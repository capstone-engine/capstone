#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: Instruction encoding formats exposed on insn.format for
PowerPC, LoongArch, SystemZ, Sparc, and Xtensa."""

import capstone as cs

CASES = (
    (
        "PowerPC",
        cs.CS_ARCH_PPC,
        cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN,
        b"\x7c\x43\x20\x14\x40\x82\x00\x14",
    ),
    (
        "LoongArch",
        cs.CS_ARCH_LOONGARCH,
        cs.CS_MODE_LOONGARCH32,
        b"\x0c\x00\x08\x14\x8c\xfd\xbf\x02",
    ),
    (
        "SystemZ",
        cs.CS_ARCH_SYSTEMZ,
        cs.CS_MODE_BIG_ENDIAN | cs.CS_MODE_SYSTEMZ_ARCH14,
        b"\x5a\x0f\x1f\xff\xc2\x09\x80\x00\x00\x00",
    ),
    (
        "Sparc",
        cs.CS_ARCH_SPARC,
        cs.CS_MODE_BIG_ENDIAN,
        b"\x80\xa0\x40\x02",
    ),
    (
        "Xtensa",
        cs.CS_ARCH_XTENSA,
        cs.CS_MODE_XTENSA_ESP32,
        b"\x60\x51\x60\x1a\x23",
    ),
)


def main() -> None:
    if cs.cs_support(cs.CS_SUPPORT_DIET):
        print("Non-diet build required for instruction details.")
        return

    for label, arch, mode, code in CASES:
        if not cs.cs_support(arch):
            continue
        md = cs.Cs(arch, mode)
        md.detail = True
        print(f"=== {label} (insn.format) ===")
        for insn in md.disasm(code, 0x1000):
            print(f"  0x{insn.address:x}: {insn.mnemonic:<16} | format = {insn.format}")
        print()


if __name__ == "__main__":
    main()
