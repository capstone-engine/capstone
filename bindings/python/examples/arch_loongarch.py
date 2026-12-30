#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: LoongArch64 (format, REG/IMM/MEM, NO_DOLLAR syntax)."""

from __future__ import annotations

import capstone as cs
from capstone import loongarch_const as la


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_LOONGARCH) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("LoongArch non-diet build required.")
        return

    code = (
        b"\x80\x80\x00\x40"  # beqz $a0, 0x1080
        b"\x63\x80\xff\x02"  # addi.d $sp, $sp, -0x20
        b"\x78\x20\xc0\x29"  # st.d $s1, $sp, 8
        b"\xa4\x18\x0c\x38"  # ldx.d $a0, $a1, $a2
    )
    md = cs.Cs(cs.CS_ARCH_LOONGARCH, cs.CS_MODE_LOONGARCH64)
    md.detail = True

    print("=== LoongArch64 (default syntax) ===")
    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(f"    format={insn.format} op_count={len(insn.operands)}")
        for i, op in enumerate(insn.operands):
            if op.type == la.LOONGARCH_OP_REG:
                desc = f"REG = {insn.reg_name(op.reg)}"
            elif op.type == la.LOONGARCH_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}"
            elif op.type == la.LOONGARCH_OP_MEM:
                base = (
                    insn.reg_name(op.mem.base)
                    if op.mem.base != la.LOONGARCH_REG_INVALID
                    else "none"
                )
                parts = [f"base={base}"]
                if op.mem.index != la.LOONGARCH_REG_INVALID:
                    parts.append(f"index={insn.reg_name(op.mem.index)}")
                if op.mem.disp != 0:
                    parts.append(f"disp=0x{op.mem.disp & 0xFFFFFFFFFFFFFFFF:x}")
                desc = f"MEM({' '.join(parts)})"
            else:
                desc = f"TYPE({op.type})"
            print(f"    operands[{i}]: {desc} [access=0x{op.access:x}]")

    print("\n=== LoongArch64 (CS_OPT_SYNTAX_NO_DOLLAR) ===")
    md.syntax = cs.CS_OPT_SYNTAX_NO_DOLLAR
    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")


if __name__ == "__main__":
    main()
