# Capstone v6 C Examples

Self-contained C examples demonstrating the Capstone v6 C API, new v6 features, and architecture-specific details.
For Python equivalents, see [`bindings/python/examples/`](../bindings/python/examples/README.md).

## Building and Running

Building examples is disabled by default (`CAPSTONE_BUILD_EXAMPLES=OFF`). Enable it via CMake:

```bash
cmake -B build -DCAPSTONE_BUILD_EXAMPLES=ON
cmake --build build
./build/examples/example_basic
```

To also run all examples through `ctest`:

```bash
cmake -B build -DCAPSTONE_BUILD_EXAMPLES=ON
cmake --build build
ctest --test-dir build --output-on-failure -R "^example_"
```

## Core API Examples

| File | APIs Covered |
| :--- | :--- |
| `basic.c` | `cs_version`, `cs_support`, `cs_open`, `cs_disasm`, `cs_free`, `cs_close`, `cs_errno`/`cs_strerror` across 8 architectures. |
| `iter.c` | Streaming disassembly with `cs_malloc` + `cs_disasm_iter` and runtime mode switching (`CS_OPT_MODE`). |
| `details.c` | `CS_OPT_DETAIL`, `cs_op_count`, `cs_op_index`, `cs_insn_group`, `cs_regs_access`, `cs_detail.writeback`, `CS_OPT_UNSIGNED`, `CS_OPT_ONLY_OFFSET_BRANCH`. |
| `skipdata.c` | `CS_OPT_SKIPDATA` and `CS_OPT_SKIPDATA_SETUP` (custom mnemonic and `cs_skipdata_cb_t` callback). |
| `custom_mnemonic.c` | Runtime mnemonic override and reset via `CS_OPT_MNEMONIC`. |
| `custom_mem.c` | Custom allocator hooks via `CS_OPT_MEM` before `cs_open`. |

## Capstone v6 Feature Examples

| File | v6 Features Covered |
| :--- | :--- |
| `v6_instruction_alias.c` | `is_alias`, `alias_id`, `usesAliasDetails`, `cs_insn_name` for real vs alias IDs, and `CS_OPT_DETAIL_REAL \| CS_OPT_ON`. |
| `v6_riscv_syntax_detail.c` | Independent RISC-V `CS_OPT_SYNTAX_{REAL,UNCOMPRESSED_REAL,ALIAS}` x `CS_OPT_DETAIL_{REAL,UNCOMPRESSED_REAL,ALIAS}` combinations. |
| `v6_illegal_insn.c` | Detecting decodable-but-ISA-illegal ("soft-fail") instructions via `cs_insn.illegal`. |
| `v6_syntax_and_detail_order.c` | `CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM`, `CS_OPT_SYNTAX_CS_REG_ALIAS`, `CS_OPT_SYNTAX_NO_DOLLAR`, `CS_OPT_SYNTAX_NOREGNAME`, `CS_OPT_SYNTAX_PERCENT`, x86 `CS_OPT_DETAIL_{INTEL,ATT}_ORDER`, and `CS_MODE_X86_{INTEL,AMD}`. |
| `v6_insn_formats.c` | Instruction encoding formats (`cs_ppc.format`, `cs_loongarch.format`, `cs_systemz.format`, `cs_sparc.format`, `cs_xtensa.format`). |
| `v6_xtensa_litbase.c` | Xtensa `L32R` literal-base configuration via `CS_OPT_LITBASE`. |
| `v6_arch_registration.c` | Static-footprint on-demand initialization with `CAPSTONE_USE_ARCH_REGISTRATION` and `cs_arch_register_*()`. |

## Architecture Guide

Start with `basic.c`, `iter.c`, and `details.c`, then check the examples relevant to your target architecture:

- **x86 / x86-64**: `arch_x86.c` (16/32/64-bit, Intel/AT&T syntax, SIB/disp, `op.access`), `v6_syntax_and_detail_order.c` (`CS_OPT_DETAIL_{INTEL,ATT}_ORDER`, `CS_MODE_X86_{INTEL,AMD}` for 66-prefixed near `Jcc`), `skipdata.c`, `custom_mnemonic.c`.
- **ARM (ARM32 / Thumb / Thumb-2 / M-Class)**: `arch_arm.c` (v6 post-index inside `ARM_OP_MEM`, positive `mem.disp` + `subtracted`, `detail->writeback`, `ARMCC_*`, `ARM_OP_SYSREG`), `iter.c` (runtime ARM <-> Thumb switch), `v6_illegal_insn.c` (`cs_insn.illegal`), `v6_syntax_and_detail_order.c` (`CS_OPT_SYNTAX_CS_REG_ALIAS`).
- **AArch64 (formerly ARM64)**: `arch_aarch64.c` (64-bit `mem.disp`, `post_index`/`writeback`, SME/predicate operands), `details.c` (`cs_regs_access`, `CS_OPT_ONLY_OFFSET_BRANCH`), `v6_instruction_alias.c` (`mov` vs `orr`, `CS_OPT_DETAIL_REAL`), `v6_syntax_and_detail_order.c` (`CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM`), `v6_arch_registration.c`.
- **MIPS (MIPS32/64, microMIPS, NanoMIPS)**: `arch_mips.c` (`CS_MODE_MIPS32R5`/`MIPS64R5`/`MICRO32R3`, `CS_MODE_MIPS_PTR64`, `op.uimm`/`is_unsigned`, `op.is_reglist`), `v6_syntax_and_detail_order.c` (`CS_OPT_SYNTAX_NO_DOLLAR`, `CS_OPT_SYNTAX_NOREGNAME`).
- **PowerPC (PPC32/64)**: `arch_ppc.c` (v6 `cs_ppc.bc` branch conditions/hints, `update_cr0`, `cs_ppc.format`), `v6_instruction_alias.c` (`rotldi` vs `rldicl`, alias vs real operand sets), `v6_syntax_and_detail_order.c` (`CS_OPT_SYNTAX_PERCENT`), `v6_insn_formats.c`.
- **RISC-V (RV32/RV64 + Extensions)**: `arch_riscv.c` (`CS_MODE_RISCV_*` extension flags, `RISCV_OP_CSR`, `rounding_mode`, `cs_regs_access`), `v6_riscv_syntax_detail.c` (independent `REAL` / `UNCOMPRESSED_REAL` / `ALIAS` syntax and detail selection).
- **LoongArch (32/64-bit)**: `arch_loongarch.c` (`cs_loongarch.format`, `REG`/`IMM`/`MEM` with base/index/disp, `CS_OPT_SYNTAX_NO_DOLLAR`), `v6_insn_formats.c`.
- **Xtensa (ESP32 / ESP32-S2 / ESP32-S3 / ESP8266)**: `arch_xtensa.c` (`cs_xtensa.format`, `REG`/`IMM`/`MEM`/`L32R` operands), `v6_xtensa_litbase.c` (`CS_OPT_LITBASE`), `v6_insn_formats.c`.
- **SystemZ & Sparc**: `v6_insn_formats.c` (`cs_systemz.format`, `cs_sparc.format`); both also support v6 instruction aliases (`v6_instruction_alias.c` pattern) and explicit endian/ISA mode selection (see [`docs/cs_v6_release_guide.md`](../docs/cs_v6_release_guide.md)).
- **Other architectures** (`Alpha`, `ARC`, `BPF`, `EVM`, `HPPA`, `M68K`, `M680X`, `MOS65XX`, `SH`, `TMS320C64x`, `TriCore`, `WASM`, `XCore`): follow `basic.c` and `details.c` together with the architecture's header in `include/capstone/<arch>.h` and reference detail printer in `cstool/cstool_<arch>.c`.
