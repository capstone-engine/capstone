#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: MIPS (MIPS32R5, MIPS64+PTR64, microMIPS32R3 reglist)."""

from __future__ import annotations

import capstone as cs
from capstone import mips_const as mips


def run_mode(label: str, mode: int, syntax: int | None, code: bytes) -> None:
    md = cs.Cs(cs.CS_ARCH_MIPS, mode)
    md.detail = True
    if syntax is not None:
        md.syntax = syntax

    print(f"=== {label} ===")
    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        for i, op in enumerate(insn.operands):
            if op.type == mips.MIPS_OP_REG:
                desc = (
                    f"REG = {insn.reg_name(op.reg)} "
                    f"(id={op.reg}, reglist={op.is_reglist})"
                )
            elif op.type == mips.MIPS_OP_IMM:
                if op.is_unsigned:
                    desc = f"UIMM = 0x{op.uimm:x}"
                else:
                    desc = f"IMM = {op.imm}"
            elif op.type == mips.MIPS_OP_MEM:
                desc = (
                    f"MEM(base={insn.reg_name(op.mem.base)} "
                    f"disp=0x{op.mem.disp & 0xFFFFFFFFFFFFFFFF:x})"
                )
            else:
                desc = f"TYPE({op.type})"
            print(f"    operands[{i}]: {desc} [access=0x{op.access:x}]")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_MIPS) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("MIPS non-diet build required.")
        return

    mips32_be = (
        b"\x0c\x10\x00\x97"
        b"\x00\x00\x00\x00"
        b"\x24\x02\x00\x0c"
        b"\x8f\xa2\x00\x00"
    )
    mips64_ptr64_be = (
        b"\x01\x80\xf8\x09"  # jalr $t4 (PTR64 selects 64-bit pointer reg)
        b"\x03\xe0\x00\x08"  # jr $ra
        b"\x24\x02\x00\x0c"  # addiu $v0, $zero, 0xc
    )
    micromips_be = b"\x21\x3f\x5c\x6d"

    run_mode(
        "MIPS32R5 big-endian (default syntax)",
        cs.CS_MODE_MIPS32R5 | cs.CS_MODE_BIG_ENDIAN,
        None,
        mips32_be,
    )
    run_mode(
        "MIPS64 big-endian + PTR64 + NO_DOLLAR",
        cs.CS_MODE_MIPS64R5 | cs.CS_MODE_BIG_ENDIAN | cs.CS_MODE_MIPS_PTR64,
        cs.CS_OPT_SYNTAX_NO_DOLLAR,
        mips64_ptr64_be,
    )
    run_mode(
        "microMIPS32R3 big-endian (reglist)",
        cs.CS_MODE_MICRO32R3 | cs.CS_MODE_BIG_ENDIAN,
        None,
        micromips_be,
    )


if __name__ == "__main__":
    main()
