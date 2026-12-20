# Capstone v6 Python Examples

Self-contained Python examples mirroring the C examples in [`examples/`](../../../examples/README.md).

## Running

Install the Capstone Python bindings (or set `PYTHONPATH=bindings/python` and `LIBCAPSTONE_PATH=<dir-with-libcapstone>`), then run any script directly:

```bash
python3 bindings/python/examples/basic.py
python3 bindings/python/examples/v6_instruction_alias.py
```

## Core API & v6 Feature Examples

| Script | Topics Covered |
| :--- | :--- |
| `basic.py` | `cs_version`, `cs_support`, `Cs.disasm`, and `Cs.disasm_lite` across 8 architectures. |
| `iter.py` | `Cs.disasm_iter` and runtime `md.mode` switching (ARM <-> Thumb). |
| `details.py` | `md.detail`, `insn.op_count`/`op_find`, `insn.groups`, `insn.regs_access()`, `insn.writeback`, `md.imm_unsigned`, `CS_OPT_ONLY_OFFSET_BRANCH`. |
| `skipdata.py` | `md.skipdata` and custom `md.skipdata_setup` callback. |
| `custom_mnemonic.py` | `md.mnemonic_setup` override and reset (`None`). |
| `v6_instruction_alias.py` | `insn.is_alias`, `insn.alias_id`, `insn.uses_alias_details`, `CS_OPT_DETAIL_REAL \| CS_OPT_ON`. |
| `v6_riscv_syntax_detail.py` | Independent RISC-V `CS_OPT_SYNTAX_*` and `CS_OPT_DETAIL_*` combinations (`REAL`, `UNCOMPRESSED_REAL`, `ALIAS`). |
| `v6_illegal_insn.py` | `insn.illegal` flag on ISA-illegal instructions. |
| `v6_syntax_and_detail_order.py` | AArch64 `EXPLICIT_WIDE_IMM`, ARM `CS_REG_ALIAS`, MIPS `NO_DOLLAR`/`NOREGNAME`, PPC `PERCENT`, x86 `DETAIL_INTEL_ORDER` and `CS_MODE_X86_{INTEL,AMD}`. |
| `v6_insn_formats.py` | `insn.format` on PowerPC, LoongArch, SystemZ, Sparc, and Xtensa. |
| `v6_xtensa_litbase.py` | Xtensa `CS_OPT_LITBASE` option for `L32R` target resolution. |

## Architecture Guide

Start with `basic.py`, `iter.py`, and `details.py`, then pick the scripts matching your target architecture:

- **x86 / x86-64**: `arch_x86.py`, `v6_syntax_and_detail_order.py`, `skipdata.py`, `custom_mnemonic.py`.
- **ARM (ARM32 / Thumb-2 / M-Class)**: `arch_arm.py`, `iter.py`, `v6_illegal_insn.py`, `v6_syntax_and_detail_order.py`.
- **AArch64**: `arch_aarch64.py`, `details.py`, `v6_instruction_alias.py`, `v6_syntax_and_detail_order.py`.
- **MIPS**: `arch_mips.py`, `v6_syntax_and_detail_order.py`.
- **PowerPC**: `arch_ppc.py`, `v6_instruction_alias.py`, `v6_syntax_and_detail_order.py`, `v6_insn_formats.py`.
- **RISC-V**: `arch_riscv.py`, `v6_riscv_syntax_detail.py`.
- **LoongArch**: `arch_loongarch.py`, `v6_insn_formats.py`.
- **Xtensa**: `arch_xtensa.py`, `v6_xtensa_litbase.py`.
- **SystemZ & Sparc**: `v6_insn_formats.py` (and `v6_instruction_alias.py` pattern for aliases).
- **Other architectures**: follow `basic.py` and `details.py` together with `capstone/<arch>.py` and `capstone/<arch>_const.py`.
