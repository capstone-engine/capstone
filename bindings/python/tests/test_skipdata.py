#!/usr/bin/env python3

# Capstone Python bindings, by Nguyen Anh Quynnh <aquynh@gmail.com>

import pytest
from capstone import *
from capstone.m68k_const import (
    M68K_INS_ILLEGAL,
    M68K_INS_INVALID,
    M68K_INS_NOP,
    M68K_INS_RTS,
    M68K_OP_IMM,
)

X86_CODE32 = b"\x8d\x4c\x32\x08\x01\xd8\x81\xc6\x34\x12\x00\x00\x00\x91\x92"
RANDOM_CODE = b"\xed\x00\x00\x00\x00\x1a\x5a\x0f\x1f\xff\xc2\x09\x80\x00\x00\x00\x07\xf7\xeb\x2a\xff\xff\x7f\x57\xe3\x01\xff\xff\x7f\x57\xeb\x00\xf0\x00\x00\x24\xb2\x4f\x00\x78"
M68K_CODE = b"\x4e\x71\xa9\xa0\x4a\xfc\xf5\x18\x4e\x75"

all_tests = (
    (CS_ARCH_X86, CS_MODE_32, X86_CODE32, "X86 32 (Intel syntax)", None),
    (CS_ARCH_ARM, CS_MODE_ARM, RANDOM_CODE, "Arm", None),
    (CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_000, M68K_CODE, "M68K", None),
)


@pytest.mark.parametrize(
    "arch,mode,code,syntax",
    [
        pytest.param(arch, mode, code, syntax, id=comment)
        for arch, mode, code, comment, syntax in all_tests
    ],
)
def test_skipdata(arch, mode, code, syntax):
    if not cs_support(arch):
        pytest.skip("unsupported architecture")
    md = Cs(arch, mode)
    if syntax is not None:
        md.syntax = syntax
    md.skipdata = True

    # Default "data" instruction's name is ".byte". To rename it to "db", just use
    # the code below.
    md.skipdata_setup = ("db", None, None)

    insns = list(md.disasm(code, 0x1000))
    assert insns
    assert all(insn.mnemonic for insn in insns)


@pytest.mark.skipif(not cs_support(CS_ARCH_M68K), reason="unsupported architecture")
def test_m68k_default_stop_and_illegal():
    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_000)
    md.detail = True

    # Truncated 1-byte input returns no instructions.
    assert list(md.disasm(b"\x4e", 0x1000)) == []

    # Without CS_OPT_SKIPDATA, disassembly stops at the first undecodable word.
    stopped = list(md.disasm(M68K_CODE, 0x1000))
    assert [(i.id, i.mnemonic, i.size) for i in stopped] == [(M68K_INS_NOP, "nop", 2)]

    # Architectural ILLEGAL (0x4afc) decodes normally without CS_OPT_SKIPDATA.
    insns = list(md.disasm(b"\x4e\x71\x4a\xfc\x4e\x75", 0x1000))
    assert [(i.id, i.mnemonic, i.op_str, i.size) for i in insns] == [
        (M68K_INS_NOP, "nop", "", 2),
        (M68K_INS_ILLEGAL, "illegal", "#$4afc", 2),
        (M68K_INS_RTS, "rts", "", 2),
    ]
    assert len(insns[1].operands) == 1
    assert insns[1].operands[0].type == M68K_OP_IMM
    assert insns[1].operands[0].imm == 0x4AFC

    # Trailing 1-byte remainder stops even with CS_OPT_SKIPDATA (default size is 2).
    md.skipdata = True
    trailing = list(md.disasm(b"\x4e\x71\xff", 0x1000))
    assert [(i.id, i.mnemonic, i.size) for i in trailing] == [(M68K_INS_NOP, "nop", 2)]


@pytest.mark.skipif(not cs_support(CS_ARCH_M68K), reason="unsupported architecture")
def test_m68k_skipdata_custom_callback():
    seen = []

    def skip_four(code, size, offset, userdata):
        seen.append((size, offset, userdata))
        return 4

    md = Cs(
        CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_CF_ISA_A | CS_MODE_M68K_CF_MAC
    )
    md.skipdata = True
    md.skipdata_setup = ("dc.b", skip_four, None)

    code_four = b"\x4e\x71\xa1\xc0\xff\xff\x4e\x75"
    insns = list(md.disasm(code_four, 0x1000))
    assert seen == [(len(code_four), 2, None)]
    assert [(i.address, i.id, i.mnemonic, i.op_str, i.size) for i in insns] == [
        (0x1000, M68K_INS_NOP, "nop", "", 2),
        (0x1002, M68K_INS_INVALID, "dc.b", "0xa1, 0xc0, 0xff, 0xff", 4),
        (0x1006, M68K_INS_RTS, "rts", "", 2),
    ]

    # Odd 1-byte skip resynchronizes at an odd address.
    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_000)
    md.skipdata = True
    md.skipdata_setup = ("db", lambda code, size, offset, ud: 1, None)
    insns = list(md.disasm(b"\x4e\x71\xff\x4e\x75", 0x1000))
    assert [(i.address, i.id, i.mnemonic, i.op_str, i.size) for i in insns] == [
        (0x1000, M68K_INS_NOP, "nop", "", 2),
        (0x1002, M68K_INS_INVALID, "db", "0xff", 1),
        (0x1003, M68K_INS_RTS, "rts", "", 2),
    ]

    # Returning 0 or more than the remaining bytes stops disassembly.
    for ret in (0, 6):
        md.skipdata_setup = ("db", lambda code, size, offset, ud, r=ret: r, None)
        stopped = list(md.disasm(b"\x4e\x71\xa9\xa0\x4e\x75", 0x1000))
        assert [(i.id, i.mnemonic, i.size) for i in stopped] == [
            (M68K_INS_NOP, "nop", 2)
        ]
