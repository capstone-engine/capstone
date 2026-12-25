#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: ARM32 and Thumb-2 (v6 post-index MEM, writeback, sysreg)."""

from __future__ import annotations

import capstone as cs
from capstone import arm_const as arm


def run_mode(label: str, mode: int, code: bytes) -> None:
    md = cs.Cs(cs.CS_ARCH_ARM, mode)
    md.detail = True

    print(f"=== {label} ===")
    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        if insn.cc == arm.ARMCC_Invalid:
            cc_str = "ARMCC_Invalid"
        elif insn.cc == arm.ARMCC_EQ:
            cc_str = "ARMCC_EQ(0)"
        elif insn.cc == arm.ARMCC_AL:
            cc_str = f"ARMCC_AL({insn.cc})"
        else:
            cc_str = str(insn.cc)
        print(
            f"    cc={cc_str} update_flags={insn.update_flags} "
            f"writeback={insn.writeback} post_index={insn.post_index}"
        )
        for i, op in enumerate(insn.operands):
            if op.type == arm.ARM_OP_REG:
                desc = f"REG = {insn.reg_name(op.reg)}"
            elif op.type == arm.ARM_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}"
            elif op.type == arm.ARM_OP_MEM:
                base = (
                    insn.reg_name(op.mem.base)
                    if op.mem.base != arm.ARM_REG_INVALID
                    else "none"
                )
                parts = [f"base={base}"]
                if op.mem.index != arm.ARM_REG_INVALID:
                    parts.append(f"index={insn.reg_name(op.mem.index)}")
                if op.mem.disp != 0:
                    parts.append(f"disp=0x{op.mem.disp & 0xFFFFFFFF:x}")
                desc = f"MEM({' '.join(parts)})"
            elif op.type == arm.ARM_OP_SYSREG:
                desc = (
                    f"SYSREG(raw=0x{op.sysop.reg.raw_val & 0xFFFFFFFF:x} "
                    f"sysm=0x{op.sysop.sysm:x})"
                )
            else:
                desc = f"TYPE({op.type})"

            flags = []
            if op.subtracted:
                flags.append("subtracted")
            if op.shift.type != arm.ARM_SFT_INVALID:
                flags.append(f"shift=({op.shift.type}, {op.shift.value})")
            suffix = f" [{', '.join(flags)}]" if flags else ""
            print(f"    operands[{i}]: {desc}{suffix}")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_ARM) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("ARM non-diet build required.")
        return

    arm32 = (
        b"\x04\xe0\x2d\xe5"  # str lr, [sp, #-4]!
        b"\x08\x10\x10\xe4"  # ldr r1, [r0], #-8
        b"\x02\x00\x81\x00"  # addeq r0, r1, r2 (ARMCC_EQ == 0)
        b"\x02\x01\x91\xe0"  # adds r0, r1, r2, lsl #2
        b"\x2a\x00\xa0\x13"  # movne r0, #0x2a
        b"\x01\x20\x90\xe7"  # ldr r2, [r0, r1]
    )
    thumb_m = b"\xef\xf3\x08\x80\x70\x47"
    run_mode("ARM32 (pre/post-index + shift)", cs.CS_MODE_ARM, arm32)
    run_mode(
        "Thumb-2 Cortex-M (sysreg)", cs.CS_MODE_THUMB | cs.CS_MODE_MCLASS, thumb_m
    )


if __name__ == "__main__":
    main()
