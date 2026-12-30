#!/usr/bin/env python3
# Capstone Disassembler Engine - v6 Python Examples
# SPDX-License-Identifier: BSD-3-Clause

"""v6 feature: Detecting decodable-but-ISA-illegal instructions via insn.illegal."""

import capstone as cs

# ARM32 LE: udf #0 (valid); pop {r0,r1,r2,r12,sp,pc} (illegal=True); udf #0
ARM_SOFTFAIL_CODE = b"\xf0\x00\xf0\xe7\x07\xb0\xbd\xe8\xf0\x00\xf0\xe7"


def main() -> None:
    if not cs.cs_support(cs.CS_ARCH_ARM):
        print("ARM support not compiled in.")
        return

    diet = cs.cs_support(cs.CS_SUPPORT_DIET)
    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM | cs.CS_MODE_LITTLE_ENDIAN)
    for insn in md.disasm(ARM_SOFTFAIL_CODE, 0x1000):
        if diet:
            print(f"  0x{insn.address:x}: id={insn.id:<6} | illegal={insn.illegal}")
        else:
            print(
                f"  0x{insn.address:x}: {insn.mnemonic:<8} {insn.op_str:<28} "
                f"| illegal={insn.illegal}"
            )


if __name__ == "__main__":
    main()
