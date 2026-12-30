#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: Instruction aliases vs real instructions (is_alias, alias_id,
uses_alias_details, and CS_OPT_DETAIL_REAL | CS_OPT_ON)."""

import capstone as cs

# PPC64 BE: rotldi r10, r20, 4 (alias of rldicl r10, r20, 4, 0)
PPC_ALIAS_CODE = b"\x7a\x8a\x20\x00"

# AArch64: mov x0, x1 (alias of orr x0, xzr, x1)
AARCH64_ALIAS_CODE = b"\xe0\x03\x01\xaa"


def inspect_alias(
    label: str, arch: int, mode: int, code: bytes, detail_opt: int
) -> None:
    if not cs.cs_support(arch):
        return

    md = cs.Cs(arch, mode)
    md.option(cs.CS_OPT_DETAIL, detail_opt)

    print(f"=== {label} ===")
    for insn in md.disasm(code, 0x1000):
        print(f"  asm: {insn.mnemonic} {insn.op_str}")
        print(f"  real id: {insn.id} ({insn.insn_name()})")
        if insn.is_alias:
            print(
                f"  is_alias: True -> alias_id: {insn.alias_id} "
                f"({md.insn_name(insn.alias_id)})"
            )
        else:
            print("  is_alias: False")
        print(f"  uses_alias_details: {insn.uses_alias_details}")
        print(f"  op_count: {len(insn.operands)}")
    print()


def main() -> None:
    if cs.cs_support(cs.CS_SUPPORT_DIET):
        print("Non-diet build required for instruction names/details.")
        return

    inspect_alias(
        "PPC64 default (alias details)",
        cs.CS_ARCH_PPC,
        cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN,
        PPC_ALIAS_CODE,
        cs.CS_OPT_ON,
    )
    inspect_alias(
        "PPC64 CS_OPT_DETAIL_REAL | CS_OPT_ON (real details)",
        cs.CS_ARCH_PPC,
        cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN,
        PPC_ALIAS_CODE,
        cs.CS_OPT_DETAIL_REAL | cs.CS_OPT_ON,
    )
    inspect_alias(
        "AArch64 default (alias details)",
        cs.CS_ARCH_AARCH64,
        cs.CS_MODE_LITTLE_ENDIAN,
        AARCH64_ALIAS_CODE,
        cs.CS_OPT_ON,
    )
    inspect_alias(
        "AArch64 CS_OPT_DETAIL_REAL | CS_OPT_ON (real details)",
        cs.CS_ARCH_AARCH64,
        cs.CS_MODE_LITTLE_ENDIAN,
        AARCH64_ALIAS_CODE,
        cs.CS_OPT_DETAIL_REAL | cs.CS_OPT_ON,
    )


if __name__ == "__main__":
    main()
