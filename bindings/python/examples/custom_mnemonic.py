#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Overriding and resetting instruction mnemonics via Cs.mnemonic_setup()."""

import capstone as cs
from capstone import x86_const as x86

# x86-32: jne 0x1010
X86_CODE = b"\x75\x0e"


def show(md: cs.Cs, label: str) -> None:
    print(f"{label}:")
    for insn in md.disasm(X86_CODE, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_X86) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("X86 non-diet build required.")
        return

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    show(md, "Default mnemonic")

    md.mnemonic_setup(x86.X86_INS_JNE, "jnz")
    show(md, "Customized X86_INS_JNE -> jnz")

    md.mnemonic_setup(x86.X86_INS_JNE, None)
    show(md, "Reset to default")


if __name__ == "__main__":
    main()
