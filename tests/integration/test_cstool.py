#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Capstone contributors
# SPDX-License-Identifier: BSD-3-Clause

"""Integration tests verifying cstool CLI flags, output layout, and error paths."""

import difflib
import re
import subprocess
import sys
from typing import Dict, List, NamedTuple, Optional


class CstoolCase(NamedTuple):
    name: str
    arch_flag: Optional[str]
    args: List[str]
    expected_stdout: str


OUTPUT_CASES: List[CstoolCase] = [
    CstoolCase(
        name="x64_basic_with_address",
        arch_flag="x86",
        args=["x64", "55 48 89 e5", "0x1000"],
        expected_stdout=(
            "1000  55                                               push\trbp\n"
            "1001  48 89 e5                                         mov\trbp, rsp\n"
        ),
    ),
    CstoolCase(
        name="x64_unsigned_immediates",
        arch_flag="x86",
        args=["-u", "x64", "48 83 c0 ff"],
        expected_stdout=(
            " 0  48 83 c0 ff                                      add\trax, 0xffffffffffffffff\n"
        ),
    ),
    CstoolCase(
        name="x64_skipdata",
        arch_flag="x86",
        args=["-s", "x64", "ff ff 90"],
        expected_stdout=(
            " 0  ff                                               .byte\t0xff\n"
            " 1  ff                                               .byte\t0xff\n"
            " 2  90                                               nop\t\n"
        ),
    ),
    CstoolCase(
        name="x64_att_syntax",
        arch_flag="x86",
        args=["x64+att", "8d 4c 32 08"],
        expected_stdout=(
            " 0  8d 4c 32 08                                      leal\t8(%rdx, %rsi), %ecx\n"
        ),
    ),
    CstoolCase(
        name="x64_detail",
        arch_flag="x86",
        args=["-d", "x64", "8d 4c 32 08", "0x1000"],
        expected_stdout=(
            "1000  8d 4c 32 08                                      lea\tecx, [rdx + rsi + 8]\n"
            "\tID: 332 (lea)\n"
            "\tPrefix:0x00 0x00 0x00 0x00 \n"
            "\tOpcode:0x8d 0x00 0x00 0x00 \n"
            "\trex: 0x0\n"
            "\taddr_size: 8\n"
            "\tmodrm: 0x4c\n"
            "\tdisp: 0x8\n"
            "\tsib: 0x32\n"
            "\t\tsib_base: rdx\n"
            "\t\tsib_index: rsi\n"
            "\t\tsib_scale: 1\n"
            "\top_count: 2\n"
            "\t\toperands[0].type: REG = ecx\n"
            "\t\toperands[0].size: 4\n"
            "\t\toperands[0].access: WRITE\n"
            "\t\toperands[1].type: MEM\n"
            "\t\t\toperands[1].mem.base: REG = rdx\n"
            "\t\t\toperands[1].mem.index: REG = rsi\n"
            "\t\t\toperands[1].mem.disp: 0x8\n"
            "\t\toperands[1].size: 4\n"
            "\t\toperands[1].access: READ\n"
            "\tRegisters read: rdx rsi\n"
            "\tRegisters modified: ecx\n"
            "\tGroups: mode64 \n\n"
        ),
    ),
    CstoolCase(
        name="aarch64_detail",
        arch_flag="aarch64",
        args=["-d", "aarch64", "2090226f"],
        expected_stdout=(
            " 0  20 90 22 6f  fmulx\tv0.8h, v1.8h, v2.h[2]\n"
            "\tID: 433 (fmulx)\n"
            "\top_count: 3\n"
            "\t\toperands[0].type: REG = q0 (vreg)\n"
            "\t\toperands[0].access: WRITE\n"
            "\t\t\tVector Arrangement Specifier: 0x810\n"
            "\t\toperands[1].type: REG = q1 (vreg)\n"
            "\t\toperands[1].access: READ\n"
            "\t\t\tVector Arrangement Specifier: 0x810\n"
            "\t\toperands[2].type: REG = q2 (vreg)\n"
            "\t\toperands[2].access: READ\n"
            "\t\t\tVector Arrangement Specifier: 0x10\n"
            "\t\t\tVector Index: 2\n"
            "\tRegisters read: fpcr q1 q2\n"
            "\tRegisters modified: q0\n"
            "\tGroups: HasNEON HasFullFP16 \n\n"
        ),
    ),
    CstoolCase(
        name="arm_detail",
        arch_flag="arm",
        args=["-d", "arm", "04e02de5"],
        expected_stdout=(
            " 0  04 e0 2d e5  str\tlr, [sp, #-4]!\n"
            "\tID: 31 (str)\n"
            "\top_count: 2\n"
            "\t\toperands[0].type: REG = r14\n"
            "\t\toperands[0].access: READ\n"
            "\t\toperands[1].type: MEM\n"
            "\t\t\toperands[1].mem.base: REG = r13\n"
            "\t\t\toperands[1].mem.disp: 0x4\n"
            "\t\toperands[1].access: WRITE\n"
            "\t\tSubtracted: True\n"
            "\tWrite-back: True\n"
            "\tPost index: False\n"
            "\tRegisters read: r14 r13\n"
            "\tRegisters modified: r13\n"
            "\tGroups: IsARM \n\n"
        ),
    ),
    CstoolCase(
        name="riscv64_detail",
        arch_flag="riscv",
        args=["-d", "riscv64", "130101ff"],
        expected_stdout=(
            " 0  13 01 01 ff  addi\tsp, sp, -0x10\n"
            "\tID: 40 (addi)\n"
            "\top_count: 3\n"
            "\t\toperands[0].type: REG = sp\n"
            "\t\toperands[0].access: WRITE\n"
            "\t\toperands[1].type: REG = sp\n"
            "\t\toperands[1].access: READ\n"
            "\t\toperands[2].type: IMM = 0xfffffffffffffff0\n"
            "\t\toperands[2].access: READ\n\n\n"
        ),
    ),
    CstoolCase(
        name="mips64_detail",
        arch_flag="mips",
        args=["-d", "mips64", "0c100097"],
        expected_stdout=(
            " 0  0c 10 00 97  jal\t0x40025c\n"
            "\tID: 35 (jal)\n"
            "\top_count: 1\n"
            "\t\toperands[0].type: IMM = 0x40025c\n"
            "\t\toperands[0].is_unsigned: true\n"
            "\tRegisters modified: ra\n"
            "\tGroups: call HasStdEnc NotInMicroMips NotNanoMips \n\n"
        ),
    ),
    CstoolCase(
        name="ppc64be_detail",
        arch_flag="ppc",
        args=["-d", "ppc64be", "43200c07"],
        expected_stdout=(
            " 0  43 20 0c 07  bcla\t0x19, lt, 0xc04\n"
            "\tID: 1708 (bcla)\n"
            "\top_count: 3\n"
            "\t\toperands[0].type: IMM = 0x19\n"
            "\t\toperands[0].access: READ\n"
            "\t\toperands[1].type: REG = 0\n"
            "\t\toperands[1].access: READ\n"
            "\t\toperands[2].type: IMM = 0xc04\n"
            "\t\toperands[2].access: READ\n"
            "\tBranch:\n"
            "\t\tbi: 0\n"
            "\t\tbo: 25\n"
            "\t\tpred CTR: nz\n"
            "\t\thint: likely-taken\n"
            "\tBranch hint (at bits): 3\n"
            "\tImplicit registers read: ctr **ROUNDING MODE**\n"
            "\tImplicit registers modified: lr ctr\n"
            "\tGroups: jump \n\n"
        ),
    ),
    CstoolCase(
        name="sparc_detail",
        arch_flag="sparc",
        args=["-d", "sparc", "bfb00c20"],
        expected_stdout=(
            " 0  bf b0 0c 20  fzeros\t%f31\n"
            "\tID: 176 (fzeros)\n"
            "\top_count: 1\n"
            "\t\toperands[0].type: REG = f31\n"
            "\t\toperands[0].access: WRITE\n"
            "\tGroups: HasVIS \n\n"
        ),
    ),
    CstoolCase(
        name="systemz_detail",
        arch_flag="systemz",
        args=["-d", "systemz", "07fe"],
        expected_stdout=(
            " 0  07 fe              br\t%r14\n"
            "\tID: 123 (br)\n"
            "\top_count: 1\n"
            "\t\toperands[0].type: REG = r14\n"
            "\t\toperands[0].access: READ\n"
            "\tGroups: jump \n\n"
        ),
    ),
    CstoolCase(
        name="ebpf_detail",
        arch_flag="bpf",
        args=["-d", "ebpf", "b70000002a000000"],
        expected_stdout=(
            " 0  b7 00 00 00 2a 00 00 00  mov64\tr0, 0x2a\n"
            "\tID: 31 (mov64)\n"
            "\tOperand count: 2\n"
            "\t\toperands[0].type: REG = r0\n"
            "\t\toperands[1].type: IMM = 0x2a\n"
            "\tRegisters read: r0\n"
            "\tRegisters modified: r0\n"
            "\tGroups: alu \n\n"
        ),
    ),
    CstoolCase(
        name="wasm_detail",
        arch_flag="wasm",
        args=["-d", "wasm", "200041016a"],
        expected_stdout=(
            " 0  20 00  get_local\t0x0\n"
            "\tID: 32 (get_local)\n"
            "\tOperand count: 1\n"
            "\t\tOperand[0] type: varuint32\n"
            "\t\tOperand[0] value: 0x0\n"
            "\t\tOperand[0] size: 1\n"
            "\tGroups: variable \n\n"
            " 2  41 01  i32.const\t0x1\n"
            "\tID: 65 (i32.const)\n"
            "\tOperand count: 1\n"
            "\t\tOperand[0] type: varuint32\n"
            "\t\tOperand[0] value: 0x1\n"
            "\t\tOperand[0] size: 1\n"
            "\tGroups: numberic \n\n"
            " 4  6a  i32.add\t\n"
            "\tID: 106 (i32.add)\n"
            "\tGroups: numberic \n\n"
        ),
    ),
    CstoolCase(
        name="loongarch64_detail",
        arch_flag="loongarch",
        args=["-d", "loongarch64", "40b2aa74"],
        expected_stdout=(
            " 0  40 b2 aa 74  xvmsub.h\t$xr0, $xr18, $xr12\n"
            "\tID: 1700 (xvmsub_h)\n"
            "\top_count: 3\n"
            "\t\toperands[0].type: REG = xr0\n"
            "\t\toperands[0].access: READ\n"
            "\t\toperands[1].type: REG = xr18\n"
            "\t\toperands[1].access: READ\n"
            "\t\toperands[2].type: REG = xr12\n"
            "\t\toperands[2].access: READ\n"
            "\tRegisters read: xr0 xr18 xr12\n\n"
        ),
    ),
]


def run_cstool(cstool_bin: str, args: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [cstool_bin, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def parse_build_flags(version_stdout: str) -> Dict[str, bool]:
    flags: Dict[str, bool] = {}
    for key, val in re.findall(r"([a-z0-9_]+)=([01])", version_stdout):
        flags[key] = val == "1"
    return flags


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-cstool>", file=sys.stderr)
        return 2

    cstool_bin = sys.argv[1]
    failures: List[str] = []

    # 1. Check -v version output and enabled architectures
    ver = run_cstool(cstool_bin, ["-v"])
    if ver.returncode != 0 or "cstool for Capstone Disassembler," not in ver.stdout:
        failures.append(
            f"version check failed (rc={ver.returncode}): {ver.stdout!r} {ver.stderr!r}"
        )
        print("\n".join(failures), file=sys.stderr)
        return 1

    build_flags = parse_build_flags(ver.stdout)
    is_diet = build_flags.get("diet", False)

    # 2. Check -h help output
    hlp = run_cstool(cstool_bin, ["-h"])
    if "Extra options:" not in hlp.stdout:
        failures.append(f"help output missing 'Extra options:' (rc={hlp.returncode})")

    # 3. Check invalid architecture handling returns non-zero
    bad_arch = run_cstool(cstool_bin, ["nonexistent_arch", "90"])
    if bad_arch.returncode == 0 or "Invalid <arch+mode>" not in bad_arch.stderr:
        failures.append(
            f"invalid arch check failed (rc={bad_arch.returncode}, stderr={bad_arch.stderr!r})"
        )

    # 4. Run exact output layout checks for enabled architectures
    executed = 0
    for case in OUTPUT_CASES:
        if case.arch_flag is not None and not build_flags.get(case.arch_flag, False):
            continue
        if is_diet and "-d" in case.args:
            continue

        executed += 1
        res = run_cstool(cstool_bin, case.args)
        if res.returncode != 0:
            failures.append(
                f"[{case.name}] non-zero exit {res.returncode}: stderr={res.stderr!r}"
            )
            continue
        if res.stdout != case.expected_stdout:
            diff = "".join(
                difflib.unified_diff(
                    case.expected_stdout.splitlines(keepends=True),
                    res.stdout.splitlines(keepends=True),
                    fromfile=f"{case.name}:expected",
                    tofile=f"{case.name}:actual",
                )
            )
            failures.append(f"[{case.name}] stdout mismatch:\n{diff}")

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1

    print(f"test_cstool: passed ({executed} output cases + CLI checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
