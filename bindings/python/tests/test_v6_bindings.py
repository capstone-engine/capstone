#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

import ctypes
from importlib import import_module

import pytest

import capstone as cs
from capstone import aarch64_const as a64
from capstone import mips_const as mips
from capstone import riscv_const as riscv
from capstone import xtensa_const as xt


def test_arch_max():
    assert cs.CS_ARCH[cs.CS_ARCH_ARC] == "CS_ARCH_ARC"
    assert cs.CS_ARCH_MAX == len(cs._cs_arch._fields_)
    assert "CS_ARCH_MAX" in cs.__all__


def test_operand_bound_flag():
    assert cs.CS_OP_BOUND == 0x40
    assert "CS_OP_BOUND" in cs.__all__


def test_riscv_reg_ending():
    assert riscv.RISCV_REG_ENDING == riscv.RISCV_REG_V0_V1_V2_V3_V4_V5_V6_V7 + 1


def test_aarch64_complete_vector_layout():
    assert a64.AARCH64LAYOUT_VL_COMPLETE == ((8 << 8) | 64) + 1


@pytest.mark.parametrize(
    "name, detail",
    [
        (name, detail)
        for name, detail in cs._cs_arch._fields_
        if hasattr(detail, "operands")
    ],
)
def test_operand_array_sizes(name, detail):
    constants = import_module(f"capstone.{name}_const")
    assert len(detail().operands) == getattr(constants, f"{name.upper()}_OPERAND_COUNT")


@pytest.mark.parametrize(
    "operand, field",
    [
        (cs.sparc.SparcOp, "access"),
        (cs.hppa.HPPAOp, "type"),
        (cs.loongarch.LoongArchOp, "type"),
        (cs.loongarch.LoongArchOp, "access"),
    ],
)
def test_operand_enum_width(operand, field):
    assert ctypes.sizeof(dict(operand._fields_)[field]) == ctypes.sizeof(ctypes.c_uint)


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
