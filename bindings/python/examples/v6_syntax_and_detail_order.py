#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: New syntax, detail-order, and CPU-quirk options across architectures."""

from __future__ import annotations

import capstone as cs


def disasm_one(
    label: str, arch: int, mode: int, syntax: int | None, code: bytes
) -> None:
    md = cs.Cs(arch, mode)
    if syntax is not None:
        md.syntax = syntax
    insns = list(md.disasm(code, 0x1000))
    if insns:
        i = insns[0]
        print(f"  {label:<44} -> {i.mnemonic} {i.op_str} (size={i.size})")
    else:
        print(f"  {label:<44} -> (failed)")


def main() -> None:
    if cs.cs_support(cs.CS_SUPPORT_DIET):
        print("Non-diet build required for syntax/mnemonic output.")
        return

    if cs.cs_support(cs.CS_ARCH_AARCH64):
        code = b"\xe4\x02\xa0\x12"
        print("=== AArch64 CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM ===")
        disasm_one("default", cs.CS_ARCH_AARCH64, cs.CS_MODE_LITTLE_ENDIAN, None, code)
        disasm_one(
            "CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM",
            cs.CS_ARCH_AARCH64,
            cs.CS_MODE_LITTLE_ENDIAN,
            cs.CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM,
            code,
        )
        print()

    if cs.cs_support(cs.CS_ARCH_ARM):
        code = b"\x0c\x10\x00\x97"
        print("=== ARM CS_OPT_SYNTAX_CS_REG_ALIAS ===")
        disasm_one(
            "default (LLVM register names)", cs.CS_ARCH_ARM, cs.CS_MODE_ARM, None, code
        )
        disasm_one(
            "CS_OPT_SYNTAX_CS_REG_ALIAS",
            cs.CS_ARCH_ARM,
            cs.CS_MODE_ARM,
            cs.CS_OPT_SYNTAX_CS_REG_ALIAS,
            code,
        )
        print()

    if cs.cs_support(cs.CS_ARCH_MIPS):
        code = b"\x24\x02\x00\x0c"
        mode = cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN
        print("=== MIPS CS_OPT_SYNTAX_NO_DOLLAR & NOREGNAME ===")
        disasm_one("default", cs.CS_ARCH_MIPS, mode, None, code)
        disasm_one(
            "CS_OPT_SYNTAX_NO_DOLLAR",
            cs.CS_ARCH_MIPS,
            mode,
            cs.CS_OPT_SYNTAX_NO_DOLLAR,
            code,
        )
        disasm_one(
            "CS_OPT_SYNTAX_NOREGNAME",
            cs.CS_ARCH_MIPS,
            mode,
            cs.CS_OPT_SYNTAX_NOREGNAME,
            code,
        )
        print()

    if cs.cs_support(cs.CS_ARCH_PPC):
        code = b"\x0c\x10\x00\x97"
        mode = cs.CS_MODE_32 | cs.CS_MODE_LITTLE_ENDIAN
        print("=== PPC CS_OPT_SYNTAX_PERCENT ===")
        disasm_one("default", cs.CS_ARCH_PPC, mode, None, code)
        disasm_one(
            "CS_OPT_SYNTAX_PERCENT",
            cs.CS_ARCH_PPC,
            mode,
            cs.CS_OPT_SYNTAX_PERCENT,
            code,
        )
        print()

    if cs.cs_support(cs.CS_ARCH_X86):
        for label, syntax, detail_order in (
            (
                "x86-64 AT&T syntax + CS_OPT_DETAIL_INTEL_ORDER",
                cs.CS_OPT_SYNTAX_ATT,
                cs.CS_OPT_DETAIL_INTEL_ORDER,
            ),
            (
                "x86-64 Intel syntax + CS_OPT_DETAIL_ATT_ORDER",
                cs.CS_OPT_SYNTAX_INTEL,
                cs.CS_OPT_DETAIL_ATT_ORDER,
            ),
        ):
            print(f"=== {label} ===")
            md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            md.syntax = syntax
            md.option(cs.CS_OPT_DETAIL, cs.CS_OPT_ON | detail_order)
            for insn in md.disasm(b"\x48\x89\xd8", 0x1000):
                ops = " ".join(
                    f"[{i}]={insn.reg_name(op.reg)}"
                    for i, op in enumerate(insn.operands)
                )
                print(f"  asm: {insn.mnemonic} {insn.op_str}")
                print(f"  detail operands: {ops}")
            print()

        jcc = b"\x66\x0f\x80\xce\xfa\xa5\xd8"
        print("=== x86-64 CS_MODE_X86_INTEL vs CS_MODE_X86_AMD ===")
        disasm_one(
            "CS_MODE_64 | CS_MODE_X86_INTEL",
            cs.CS_ARCH_X86,
            cs.CS_MODE_64 | cs.CS_MODE_X86_INTEL,
            None,
            jcc,
        )
        disasm_one(
            "CS_MODE_64 | CS_MODE_X86_AMD",
            cs.CS_ARCH_X86,
            cs.CS_MODE_64 | cs.CS_MODE_X86_AMD,
            None,
            jcc,
        )


if __name__ == "__main__":
    main()
