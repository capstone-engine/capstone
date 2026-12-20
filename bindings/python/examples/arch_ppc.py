#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: PowerPC 64-bit BE (bc details, format, update_cr0, aliases)."""

from __future__ import annotations

import capstone as cs
from capstone import ppc_const as ppc


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_PPC) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("PowerPC non-diet build required.")
        return

    code = (
        b"\x7a\x8a\x20\x00"  # rotldi r10, r20, 4 (alias of rldicl)
        b"\x43\x20\x0c\x07"  # bcla 0x19, lt, 0xc04 (pred_ctr + hint)
        b"\x41\x80\x00\x18"  # bt lt, 0x1020 (pred_cr + crX)
        b"\x7c\x43\x20\x15"  # addc. r2, r3, r4 (update_cr0=True)
        b"\x80\x3f\x00\x10"  # lwz r1, 0x10(r31) (base + disp)
        b"\x7c\x22\x18\x2e"  # lwzx r1, r2, r3 (base + offset)
    )

    md = cs.Cs(cs.CS_ARCH_PPC, cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN)
    md.detail = True

    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(
            f"    format={insn.format} update_cr0={insn.update_cr0} "
            f"is_alias={insn.is_alias}"
        )
        for i, op in enumerate(insn.operands):
            if op.type == ppc.PPC_OP_REG:
                desc = f"REG = {insn.reg_name(op.reg)}"
            elif op.type == ppc.PPC_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}"
            elif op.type == ppc.PPC_OP_MEM:
                base = (
                    insn.reg_name(op.mem.base)
                    if op.mem.base != ppc.PPC_REG_INVALID
                    else "none"
                )
                parts = [f"base={base}"]
                if op.mem.offset != ppc.PPC_REG_INVALID:
                    parts.append(f"offset={insn.reg_name(op.mem.offset)}")
                if op.mem.disp != 0:
                    parts.append(f"disp=0x{op.mem.disp & 0xFFFFFFFF:x}")
                desc = f"MEM({' '.join(parts)})"
            else:
                desc = f"TYPE({op.type})"
            print(f"    operands[{i}]: {desc} [access=0x{op.access:x}]")

        bc = insn.bc
        if (
            bc.pred_cr != ppc.PPC_PRED_INVALID
            or bc.pred_ctr != ppc.PPC_PRED_INVALID
        ):
            parts = [f"bo={bc.bo}", f"bi={bc.bi}"]
            if bc.pred_cr != ppc.PPC_PRED_INVALID:
                parts.append(f"pred_cr={bc.pred_cr}")
            if bc.pred_ctr != ppc.PPC_PRED_INVALID:
                parts.append(f"pred_ctr={bc.pred_ctr}")
            parts.append(f"hint={bc.hint}")
            if bc.crX != ppc.PPC_REG_INVALID:
                parts.append(f"crX={insn.reg_name(bc.crX)}")
            print(f"    branch: {' '.join(parts)}")


if __name__ == "__main__":
    main()
