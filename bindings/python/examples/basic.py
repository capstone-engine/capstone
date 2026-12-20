#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Basic Python API usage: cs_version, cs_support, Cs.disasm, and disasm_lite."""

import capstone as cs

SAMPLES = (
    (
        "x86-64",
        cs.CS_ARCH_X86,
        cs.CS_MODE_64,
        b"\x55\x48\x8b\x05\xb8\x13\x00\x00",
    ),
    (
        "ARM32 (little-endian)",
        cs.CS_ARCH_ARM,
        cs.CS_MODE_ARM,
        b"\x04\xe0\x2d\xe5\x00\x00\xa0\xe3",
    ),
    (
        "AArch64",
        cs.CS_ARCH_AARCH64,
        cs.CS_MODE_LITTLE_ENDIAN,
        b"\x21\x7c\x02\x9b\xe1\x0b\x40\xb9",
    ),
    (
        "MIPS32 (big-endian)",
        cs.CS_ARCH_MIPS,
        cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN,
        b"\x24\x02\x00\x0c\x8f\xa2\x00\x00",
    ),
    (
        "PowerPC 64 (big-endian)",
        cs.CS_ARCH_PPC,
        cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN,
        b"\x7a\x8a\x20\x00\x7c\x43\x20\x14",
    ),
    (
        "RISC-V 64",
        cs.CS_ARCH_RISCV,
        cs.CS_MODE_RISCV64,
        b"\x13\x05\x15\x00\x93\x85\xf5\xff",
    ),
    (
        "LoongArch 64",
        cs.CS_ARCH_LOONGARCH,
        cs.CS_MODE_LOONGARCH64,
        b"\x80\x80\x00\x40\x63\x80\xff\x02",
    ),
    (
        "Xtensa",
        cs.CS_ARCH_XTENSA,
        cs.CS_MODE_XTENSA_ESP32,
        b"\x60\x51\x60\x1a\x23",
    ),
)


def main() -> None:
    major, minor, _ = cs.cs_version()
    diet = cs.cs_support(cs.CS_SUPPORT_DIET)
    print(f"Capstone API {major}.{minor} (diet={diet})\n")

    for label, arch, mode, code in SAMPLES:
        print(f"=== {label} ===")
        if not cs.cs_support(arch):
            print("  (architecture not compiled in)\n")
            continue

        md = cs.Cs(arch, mode)
        for insn in md.disasm(code, 0x1000):
            if diet:
                print(f"  0x{insn.address:x}:\tid={insn.id} ({insn.size}B)")
            else:
                print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print()

    if cs.cs_support(cs.CS_ARCH_X86) and not diet:
        print("=== Lightweight tuple API: disasm_lite (x86-64) ===")
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        for address, size, mnemonic, op_str in md.disasm_lite(
            b"\x55\x48\x8b\x05\xb8\x13\x00\x00", 0x1000
        ):
            print(f"  0x{address:x} ({size}B):\t{mnemonic}\t{op_str}")


if __name__ == "__main__":
    main()
