#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture-neutral detail APIs: groups, op_count/op_find, regs_access,
writeback, imm_unsigned, and CS_OPT_ONLY_OFFSET_BRANCH."""

import capstone as cs
from capstone import aarch64_const as a64

# AArch64: stp x29, x30, [sp, #-16]!; b #-4; sub x0, x1, #0x10
AARCH64_CODE = (
    b"\xfd\x7b\xbf\xa9"
    b"\xff\xff\xff\x17"
    b"\x20\x40\x00\xd1"
)


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_AARCH64) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("AArch64 non-diet build required.")
        return

    md = cs.Cs(cs.CS_ARCH_AARCH64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    print("=== Default (resolved branch target, signed immediates) ===")
    for insn in md.disasm(AARCH64_CODE, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(f"    writeback: {insn.writeback}")
        print(f"    in CS_GRP_BRANCH_RELATIVE: {insn.group(cs.CS_GRP_BRANCH_RELATIVE)}")
        print(
            f"    sp read={insn.reg_read(a64.AARCH64_REG_SP)} "
            f"write={insn.reg_write(a64.AARCH64_REG_SP)}"
        )
        reg_cnt = insn.op_count(a64.AARCH64_OP_REG)
        if reg_cnt:
            first_reg = insn.op_find(a64.AARCH64_OP_REG, 1)
            print(
                f"    REG operands: {reg_cnt} (first={insn.reg_name(first_reg.reg)})"
            )
        if insn.groups:
            names = [insn.group_name(g) for g in insn.groups]
            print(f"    groups: {', '.join(names)}")
        regs_read, regs_write = insn.regs_access()
        if regs_read:
            print("    all regs read:", " ".join(insn.reg_name(r) for r in regs_read))
        if regs_write:
            print(
                "    all regs written:",
                " ".join(insn.reg_name(r) for r in regs_write),
            )

    print("\n=== CS_OPT_ONLY_OFFSET_BRANCH + imm_unsigned ===")
    md.option(cs.CS_OPT_ONLY_OFFSET_BRANCH, cs.CS_OPT_ON)
    md.imm_unsigned = True
    for insn in md.disasm(AARCH64_CODE, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")


if __name__ == "__main__":
    main()
