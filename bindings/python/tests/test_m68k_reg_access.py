import pytest
from capstone import CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_020, Cs


# The YAML runner skips register lists when the expected list is empty.
@pytest.mark.parametrize(
    "code,reads,writes",
    [
        pytest.param("4a88", ["a0"], [], id="tst"),
        pytest.param("e8c00782", ["d0"], [], id="bftst"),
        pytest.param("e8c00862", ["d0", "d1", "d2"], [], id="bftst-dynamic"),
        pytest.param("ba84", ["d4", "d5"], [], id="cmp"),
        pytest.param("bbc6", ["d6", "a5"], [], id="cmpa"),
        pytest.param("0c0000ff", ["d0"], [], id="cmpi"),
        pytest.param("4880", ["d0"], ["d0"], id="ext"),
        pytest.param("49c0", ["d0"], ["d0"], id="extb"),
        pytest.param("4485", ["d5"], ["d5"], id="neg"),
        pytest.param("4684", ["d4"], ["d4"], id="not"),
        pytest.param("4841", ["d1"], ["d1"], id="swap"),
        pytest.param("4281", [], ["d1"], id="clr"),
        pytest.param("7000", [], ["d0"], id="moveq"),
        pytest.param("6010", [], [], id="bra"),
        pytest.param("50c80010", [], [], id="dbt"),
        pytest.param("f248000f0000", [], [], id="fdbt"),
        pytest.param("f249001f0000", [], [], id="fdbst"),
    ],
)
def test_m68k_reg_access(code, reads, writes):
    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_020)
    md.detail = True
    (insn,) = md.disasm(bytes.fromhex(code), 0)
    assert [insn.reg_name(reg) for reg in insn.regs_read] == reads
    assert [insn.reg_name(reg) for reg in insn.regs_write] == writes
    assert insn.regs_access() == (insn.regs_read, insn.regs_write)
