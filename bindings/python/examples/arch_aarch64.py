#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: AArch64 (writeback, post-index, SME, explicit wide imm)."""

from __future__ import annotations

import capstone as cs
from capstone import aarch64_const as a64


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_AARCH64) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("AArch64 non-diet build required.")
        return

    code = (
        b"\xfd\x7b\xbf\xa9"  # stp x29, x30, [sp, #-16]!
        b"\xe1\x07\x41\xb8"  # ldr w1, [sp], #16
        b"\xc0\x08\x9f\xe0"  # ld1w {za0h.s[w12, 0]}, p2/z, [x6]
        b"\xe4\x02\xa0\x12"  # movn w4, #0x17, lsl #16
    )

    md = cs.Cs(cs.CS_ARCH_AARCH64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.syntax = cs.CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM

    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(
            f"    writeback={insn.writeback} post_index={insn.post_index} "
            f"update_flags={insn.update_flags}"
        )
        for i, op in enumerate(insn.operands):
            if op.type == a64.AARCH64_OP_REG:
                vtag = " (vreg)" if op.is_vreg else ""
                desc = f"REG = {insn.reg_name(op.reg)}{vtag}"
            elif op.type == a64.AARCH64_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}"
            elif op.type == a64.AARCH64_OP_MEM:
                base = (
                    insn.reg_name(op.mem.base)
                    if op.mem.base != a64.AARCH64_REG_INVALID
                    else "none"
                )
                parts = [f"base={base}"]
                if op.mem.index != a64.AARCH64_REG_INVALID:
                    parts.append(f"index={insn.reg_name(op.mem.index)}")
                if op.mem.disp != 0:
                    parts.append(f"disp=0x{op.mem.disp & 0xFFFFFFFFFFFFFFFF:x}")
                desc = f"MEM({' '.join(parts)})"
            elif op.type == a64.AARCH64_OP_SME:
                tile = (
                    insn.reg_name(op.sme.tile)
                    if op.sme.tile != a64.AARCH64_REG_INVALID
                    else "none"
                )
                sreg = (
                    insn.reg_name(op.sme.slice_reg)
                    if op.sme.slice_reg != a64.AARCH64_REG_INVALID
                    else "none"
                )
                desc = (
                    f"SME(type={op.sme.type} tile={tile} slice_reg={sreg} "
                    f"vertical={op.sme.is_vertical})"
                )
            elif op.type == a64.AARCH64_OP_PRED:
                pred = op.pred
                preg = (
                    insn.reg_name(pred.reg)
                    if pred.reg != a64.AARCH64_REG_INVALID
                    else "none"
                )
                desc = f"PRED(reg={preg})"
            else:
                desc = f"TYPE({op.type})"

            shift = (
                f" [shift={op.shift.type} val={op.shift.value}]"
                if op.shift.type != a64.AARCH64_SFT_INVALID
                else ""
            )
            print(f"    operands[{i}]: {desc}{shift}")


if __name__ == "__main__":
    main()
