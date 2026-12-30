#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

import capstone as cs
from capstone import aarch64_const as a64
from capstone import mips_const as mips
from capstone import xtensa_const as xt


def test_xtensa_litbase_and_op_layout():
    # Two Xtensa L32R instructions
    code = b"\x11\x00\x00\x11\xff\xff"
    md = cs.Cs(cs.CS_ARCH_XTENSA, cs.CS_MODE_XTENSA_ESP32)
    md.detail = True

    default_ops = [i.op_str for i in md.disasm(code, 0x100000)]
    assert default_ops == ["a1, . 0xc0000", "a1, . 0x100000"]

    md.option(cs.CS_OPT_LITBASE, 0xFFFFF001)
    custom_insns = list(md.disasm(code, 0x100000))
    assert [i.op_str for i in custom_insns] == [
        "a1, . 0xfffbf000",
        "a1, . 0xffffeffc",
    ]
    assert custom_insns[0].format != 0
    assert custom_insns[0].operands[0].type == xt.XTENSA_OP_REG
    assert custom_insns[0].operands[1].type == xt.XTENSA_OP_L32R

    md.option(cs.CS_OPT_LITBASE, 0)
    reset_ops = [i.op_str for i in md.disasm(code, 0x100000)]
    assert reset_ops == default_ops


def test_aarch64_op_pred():
    # ld1w {za0h.s[w12, 0]}, p2/z, [x6]
    md = cs.Cs(cs.CS_ARCH_AARCH64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    insns = list(md.disasm(b"\xc0\x08\x9f\xe0", 0x1000))
    assert len(insns) == 1
    pred_op = insns[0].operands[1]
    assert pred_op.type == a64.AARCH64_OP_PRED
    assert pred_op.pred.reg == a64.AARCH64_REG_P2
    assert pred_op.pred.imm_index == -1


def test_mips_op_uimm():
    # ori $v1, $v0, 0xffff
    md = cs.Cs(cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN)
    md.detail = True
    insns = list(md.disasm(b"\x34\x43\xff\xff", 0x1000))
    assert len(insns) == 1
    imm_op = insns[0].operands[2]
    assert imm_op.type == mips.MIPS_OP_IMM
    assert imm_op.is_unsigned
    assert imm_op.uimm == 0xFFFF


def test_wasm_numeric_instruction_ids():
    from capstone import wasm_const as wasm

    md = cs.Cs(cs.CS_ARCH_WASM, 0)
    insns = list(md.disasm(b"\x55\xa7\xa8", 0))
    assert [insn.id for insn in insns] == [
        wasm.WASM_INS_I64_GT_S,
        wasm.WASM_INS_I32_WRAP_I64,
        wasm.WASM_INS_I32_TRUNC_S_F32,
    ]
    assert wasm.WASM_INS_I32_WARP_I64 == wasm.WASM_INS_I32_WRAP_I64
