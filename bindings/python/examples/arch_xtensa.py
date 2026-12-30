#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: Xtensa ESP32 (format, REG/IMM/MEM/L32R operands and access)."""

from __future__ import annotations

import capstone as cs
from capstone import xtensa_const as xt


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_XTENSA) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("Xtensa non-diet build required.")
        return

    code = (
        b"\x60\x51\x60"  # abs a5, a6
        b"\x1a\x23"  # add.n a2, a3, a1
        b"\x18\x23"  # l32i.n a1, a3, 8
        b"\x12\xaf\xff"  # movi a1, -1
        b"\x11\xff\xff"  # l32r a1, ...
    )

    md = cs.Cs(cs.CS_ARCH_XTENSA, cs.CS_MODE_XTENSA_ESP32)
    md.detail = True

    for insn in md.disasm(code, 0x100000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(f"    format={insn.format} op_count={len(insn.operands)}")
        for i, op in enumerate(insn.operands):
            if op.type == xt.XTENSA_OP_REG:
                desc = f"REG = {insn.reg_name(op.reg)}"
            elif op.type == xt.XTENSA_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFF:x}"
            elif op.type == xt.XTENSA_OP_MEM:
                desc = (
                    f"MEM(base={insn.reg_name(op.mem.base)} "
                    f"disp=0x{op.mem.disp & 0xFFFFFFFF:x})"
                )
            elif op.type == xt.XTENSA_OP_L32R:
                desc = f"L32R = 0x{op.imm & 0xFFFFFFFF:x}"
            else:
                desc = f"TYPE({op.type})"
            print(f"    operands[{i}]: {desc} [access=0x{op.access:x}]")


if __name__ == "__main__":
    main()
