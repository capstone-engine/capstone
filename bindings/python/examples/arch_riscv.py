#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: RISC-V (extensions, CSR, rounding_mode, regs_access)."""

from __future__ import annotations

import capstone as cs
from capstone import riscv_const as rv


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_RISCV) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("RISC-V non-diet build required.")
        return

    code = (
        b"\x2e\x85"  # mv a0, a1 (compressed)
        b"\x13\x05\x15\x00"  # addi a0, a0, 1
        b"\x73\x15\x04\xc0"  # csrrw a0, cycle, s0
        b"\x53\x72\x73\x00"  # fadd.s ft4, ft6, ft7
        b"\x03\x25\x81\x00"  # lw a0, 8(sp)
    )

    mode = (
        cs.CS_MODE_RISCV32
        | cs.CS_MODE_RISCV_C
        | cs.CS_MODE_RISCV_A
        | cs.CS_MODE_RISCV_FD
    )
    md = cs.Cs(cs.CS_ARCH_RISCV, mode)
    md.detail = True

    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        if insn.rounding_mode != rv.RISCV_RM_INVALID:
            print(f"    rounding_mode={insn.rounding_mode}")
        for i, op in enumerate(insn.operands):
            if op.type == rv.RISCV_OP_REG:
                desc = f"REG = {insn.reg_name(op.reg)}"
            elif op.type == rv.RISCV_OP_IMM:
                desc = f"IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}"
            elif op.type == rv.RISCV_OP_MEM:
                desc = (
                    f"MEM(base={insn.reg_name(op.mem.base)} "
                    f"disp=0x{op.mem.disp & 0xFFFFFFFFFFFFFFFF:x})"
                )
            elif op.type == rv.RISCV_OP_CSR:
                desc = f"CSR = 0x{op.csr:x}"
            else:
                desc = f"TYPE({op.type})"
            print(f"    operands[{i}]: {desc} [access=0x{op.access:x}]")

        regs_read, regs_write = insn.regs_access()
        if regs_read:
            print("    regs_read:", " ".join(insn.reg_name(r) for r in regs_read))
        if regs_write:
            print(
                "    regs_write:", " ".join(insn.reg_name(r) for r in regs_write)
            )


if __name__ == "__main__":
    main()
