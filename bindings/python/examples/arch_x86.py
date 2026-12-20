#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""Architecture example: X86 (32/64-bit, Intel/AT&T syntax, operand details)."""

from __future__ import annotations

import capstone as cs
from capstone import x86_const as x86


def access_str(access: int) -> str:
    if access == (cs.CS_AC_READ | cs.CS_AC_WRITE):
        return "READ | WRITE"
    if access == cs.CS_AC_READ:
        return "READ"
    if access == cs.CS_AC_WRITE:
        return "WRITE"
    return "NONE"


def run_case(label: str, mode: int, syntax: int, code: bytes) -> None:
    md = cs.Cs(cs.CS_ARCH_X86, mode)
    md.detail = True
    md.syntax = syntax

    print(f"=== {label} ===")
    for insn in md.disasm(code, 0x1000):
        print(f"  0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
        print(
            f"    addr_size={insn.addr_size} modrm=0x{insn.modrm:02x} "
            f"rex=0x{insn.rex:02x} op_count={len(insn.operands)}"
        )
        for i, op in enumerate(insn.operands):
            acc = access_str(op.access)
            prefix = f"    operands[{i}] (size={op.size}, access={acc}):"
            if op.type == x86.X86_OP_REG:
                print(f"{prefix} REG = {insn.reg_name(op.reg)}")
            elif op.type == x86.X86_OP_IMM:
                print(f"{prefix} IMM = 0x{op.imm & 0xFFFFFFFFFFFFFFFF:x}")
            elif op.type == x86.X86_OP_MEM:
                parts = []
                if op.mem.segment != x86.X86_REG_INVALID:
                    parts.append(f"seg={insn.reg_name(op.mem.segment)}")
                if op.mem.base != x86.X86_REG_INVALID:
                    parts.append(f"base={insn.reg_name(op.mem.base)}")
                if op.mem.index != x86.X86_REG_INVALID:
                    parts.append(f"index={insn.reg_name(op.mem.index)}*{op.mem.scale}")
                if op.mem.disp != 0:
                    parts.append(f"disp=0x{op.mem.disp & 0xFFFFFFFFFFFFFFFF:x}")
                print(f"{prefix} MEM({' '.join(parts)})")
    print()


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_X86) or cs.cs_support(cs.CS_SUPPORT_DIET):
        print("X86 non-diet build required.")
        return

    x64 = (
        b"\x55"  # push rbp
        b"\x48\x8b\x05\xb8\x13\x00\x00"  # mov rax, [rip + 0x13b8]
        b"\x48\x8d\x4c\xb2\x10"  # lea rcx, [rdx + rsi*4 + 0x10]
        b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00"  # mov rax, fs:[0x28]
    )
    x32 = b"\xba\xcd\xab\x00\x00\x01\xd8"
    run_case("x86-64 (Intel syntax)", cs.CS_MODE_64, cs.CS_OPT_SYNTAX_INTEL, x64)
    run_case("x86-32 (AT&T syntax)", cs.CS_MODE_32, cs.CS_OPT_SYNTAX_ATT, x32)


if __name__ == "__main__":
    main()
