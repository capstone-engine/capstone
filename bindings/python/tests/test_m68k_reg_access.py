# SPDX-License-Identifier: BSD-3

import pytest

from capstone import CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_040, Cs, cs_support


@pytest.fixture(scope="module")
def md():
    if not cs_support(CS_ARCH_M68K):
        pytest.skip("unsupported architecture")
    handle = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_040)
    handle.detail = True
    return handle


@pytest.mark.parametrize(
    "code, mnemonic, reads, writes",
    [
        ("b001", "cmp.b", ["d1", "d0"], []),
        ("b1c0", "cmpa.l", ["d0", "a0"], []),
        ("0c000000", "cmpi.b", ["d0"], []),
        ("4a80", "tst.l", ["d0"], []),
        ("e8c00782", "bftst", ["d0"], []),
        ("e8c20863", "bftst", ["d2", "d1", "d3"], []),
        ("e9c32863", "bfextu", ["d3", "d1"], ["d2"]),
        ("efc01008", "bfins", ["d1", "d0"], ["d0"]),
        ("eaf008630800", "bfchg", ["d0", "a0", "d1", "d3"], []),
        ("50c8fffe", "dbt", [], []),
        ("51c8ffb2", "dbra", ["d0"], ["d0"]),
        ("56c8fffe", "dbne", ["d0"], ["d0"]),
        ("f2480001fffe", "fdbeq", ["d0"], ["d0"]),
        ("f248000ffffe", "fdbt", [], []),
        ("f248001ffffe", "fdbst", [], []),
        ("61ff000005f8", "bsr.l", ["a7"], ["a7"]),
        ("4eaeff3a", "jsr", ["a6", "a7"], ["a7"]),
        ("4e97", "jsr", ["a7"], ["a7"]),
        ("486a0008", "pea.l", ["a2", "a7"], ["a7"]),
        ("4e75", "rts", ["a7"], ["a7"]),
        ("480efffffff8", "link.l", ["a6", "a7"], ["a6", "a7"]),
        ("4e57fff8", "link.w", ["a7"], ["a7"]),
        ("4e5f", "unlk", ["a7"], ["a7"]),
        ("4ed7", "jmp", ["a7"], []),
        ("f2000538", "fcmp", ["fp1", "fp2"], []),
        ("f200003a", "ftst", ["fp0"], []),
        ("d101", "addx.b", ["d1", "d0"], ["d0"]),
        ("9001", "sub.b", ["d1", "d0"], ["d0"]),
        ("9101", "subx.b", ["d1", "d0"], ["d0"]),
        ("c001", "and.b", ["d1", "d0"], ["d0"]),
        ("b101", "eor.b", ["d0", "d1"], ["d1"]),
        ("e118", "rol.b", ["d0"], ["d0"]),
        ("e018", "ror.b", ["d0"], ["d0"]),
        ("c141", "exg.l", ["d0", "d1"], ["d0", "d1"]),
        ("80c1", "divu.w", ["d1", "d0"], ["d0"]),
        ("81c1", "divs.w", ["d1", "d0"], ["d0"]),
        ("c0c1", "mulu.w", ["d1", "d0"], ["d0"]),
        ("4c001800", "muls.l", ["d0", "d1"], ["d1"]),
        ("1018", "move.b", ["a0"], ["a0", "d0"]),
        ("1118", "move.b", ["a0"], ["a0"]),
        ("35600004", "move.w", ["a0", "a2"], ["a0"]),
        ("24353000", "move.l", ["d3", "a5"], ["d2"]),
        ("2058", "movea.l", ["a0"], ["a0"]),
        ("b109", "cmpm.b", ["a1", "a0"], ["a1", "a0"]),
        ("4cdf8001", "movem.l", ["a7"], ["a7", "d0"]),
        ("f21fd0a0", "fmovem", ["a7"], ["a7", "fp0", "fp2"]),
        ("f200001a", "fneg", ["fp0"], ["fp0"]),
        ("f2000058", "fsabs", ["fp0"], ["fp0"]),
        ("f200005c", "fdabs", ["fp0"], ["fp0"]),
        ("f200005a", "fsneg", ["fp0"], ["fp0"]),
        ("f200005e", "fdneg", ["fp0"], ["fp0"]),
    ],
)
def test_reg_access(md, code, mnemonic, reads, writes):
    (insn,) = md.disasm(bytes.fromhex(code), 0)
    assert insn.mnemonic == mnemonic
    read, write = insn.regs_access()
    assert [insn.reg_name(reg) for reg in read] == reads
    assert [insn.reg_name(reg) for reg in write] == writes


@pytest.mark.parametrize(
    "code, mnemonic",
    [("f2000025", "frem"), ("f2000026", "fscale"), ("f2000027", "fsglmul")],
)
def test_dyadic_same_register(md, code, mnemonic):
    (insn,) = md.disasm(bytes.fromhex(code), 0)
    assert (insn.mnemonic, insn.op_str) == (mnemonic, "fp0, fp0")
    assert [insn.reg_name(op.reg) for op in insn.operands] == ["fp0", "fp0"]
