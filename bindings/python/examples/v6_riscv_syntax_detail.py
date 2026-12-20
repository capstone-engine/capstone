#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: Independent RISC-V syntax & detail selection across
REAL, UNCOMPRESSED_REAL, and ALIAS forms."""

import capstone as cs
from capstone import riscv_const as rv

# RV32C compressed instructions: c.mv a0, a1; c.nop; c.addi4spn s0, sp, 0x3fc
RV32C_CODE = b"\x2e\x85\x01\x00\xe0\x1f"


def fmt_op(insn: cs.CsInsn, op) -> str:
    if op.type == rv.RISCV_OP_REG:
        return insn.reg_name(op.reg)
    if op.type == rv.RISCV_OP_IMM:
        return hex(op.imm)
    return f"type({op.type})"


def show_combo(label: str, syntax_opt: int, detail_opt: int) -> None:
    md = cs.Cs(cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV32 | cs.CS_MODE_RISCV_C)
    md.syntax = syntax_opt
    md.option(cs.CS_OPT_DETAIL, detail_opt | cs.CS_OPT_ON)

    print(f"=== {label} ===")
    for insn in md.disasm(RV32C_CODE, 0x1000):
        ops = ", ".join(fmt_op(insn, op) for op in insn.operands)
        text = f"{insn.mnemonic} {insn.op_str}".strip()
        print(
            f"  0x{insn.address:x}: {text:<24} | id={insn.insn_name():<14} "
            f"is_alias={int(insn.is_alias)} ops=[{ops}]"
        )
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_RISCV) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("RISC-V non-diet build required.")
        return

    show_combo(
        "Default: SYNTAX_ALIAS + DETAIL_ALIAS",
        cs.CS_OPT_SYNTAX_ALIAS,
        cs.CS_OPT_DETAIL_ALIAS,
    )
    show_combo(
        "SYNTAX_REAL + DETAIL_REAL (compressed as-is)",
        cs.CS_OPT_SYNTAX_REAL,
        cs.CS_OPT_DETAIL_REAL,
    )
    show_combo(
        "SYNTAX_UNCOMPRESSED_REAL + DETAIL_UNCOMPRESSED_REAL",
        cs.CS_OPT_SYNTAX_UNCOMPRESSED_REAL,
        cs.CS_OPT_DETAIL_UNCOMPRESSED_REAL,
    )
    show_combo(
        "Mixed: SYNTAX_REAL + DETAIL_UNCOMPRESSED_REAL",
        cs.CS_OPT_SYNTAX_REAL,
        cs.CS_OPT_DETAIL_UNCOMPRESSED_REAL,
    )


if __name__ == "__main__":
    main()
