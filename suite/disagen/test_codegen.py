import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from .codegen_c import emit_disassembler_inc, emit_print_tables_inc
from .pattern import parse_match_units
from .spec import load_arch_spec
from .test_support import ROOT, SPEC_DIR, load_spec, rule
from .verify import build_and_verify


def immediate(arg, access="W"):
    return f"{access}:imm({arg})"


class CodegenTests(unittest.TestCase):
    def test_split_field_must_fit_uint32(self):
        with self.assertRaisesRegex(ValueError, "field 'v' exceeds 32 bits"):
            parse_match_units(["10000000 v[39:32]", "v[31:16]", "v[15:0]"])

    def test_output_paths_must_be_distinct(self):
        with TemporaryDirectory() as temp:
            output = Path(temp) / "gen.inc"
            output.write_bytes(b"keep")
            alias = Path(temp) / "alias.inc"
            os.link(output, alias)
            for other in (str(output), f"{temp}/./gen.inc", str(alias)):
                with self.subTest(other=other):
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "suite.disagen",
                            "--spec",
                            SPEC_DIR / "arch.json",
                            "--output",
                            output,
                            "--print-output",
                            other,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("different files", result.stderr)
                    self.assertEqual(output.read_bytes(), b"keep")

    def test_field_check_count_must_fit_descriptor(self):
        fields = [f"v{i}" for i in range(256)]
        tails = [
            " ".join(f"{field}:2" for field in fields[i : i + 16])
            for i in range(0, len(fields), 16)
        ]
        pairs = {"pair": {"bits": 2, "values": {"a": "00", "b": "11"}}}
        constraints = dict.fromkeys(fields, "pair")
        spec = load_spec(
            rule("too_many", "0" * 16, *tails, match={"constrain": constraints}),
            bit_sets=pairs,
        )
        with self.assertRaisesRegex(ValueError, "too_many.*field-check count"):
            emit_disassembler_inc(spec, build_and_verify(spec))
        del constraints[fields[-1]]
        self._dispatch_cases(
            [
                rule(
                    "limit",
                    "0" * 16,
                    *tails,
                    match={"constrain": constraints},
                    insn="MINI_INS_ADD",
                )
            ],
            [
                ("00" * 65 + "01", "BASE", 66, "ADD"),
                ("00" * 65 + "04", "BASE", 0, "INVALID"),
            ],
            unit_bits=16,
            bit_sets=pairs,
        )

    def test_generated_decoder(self):
        cc = shutil.which("cc") or shutil.which("clang")
        if not cc:
            self.skipTest("requires a C99 compiler")

        arch = json.loads((SPEC_DIR / "arch.json").read_text(encoding="utf-8"))
        features = arch["features"]
        features["implies"]["CF_ISA_B"] = ["CF_ISA_A_PLUS"]
        tables = json.loads((SPEC_DIR / "tables.json").read_text(encoding="utf-8"))[
            "tables"
        ]
        cmd = [
            rule(
                "a",
                "0010000000000000",
                "0000000000000001",
                match={"tail_mode": "SOFT"},
                groups=["JUMP"],
            ),
            rule(
                "b",
                "0010000000000000",
                "0000000000000010",
                match={"tail_mode": "SOFT"},
                insn="M68K_INS_BRA",
                groups=["JUMP", "BRANCH_RELATIVE"],
            ),
            rule(
                "split",
                "010000000000000 v[1]",
                "000000000000000 v[0]",
                match={"tail_mode": "SOFT", "constrain": {"v": "two"}},
                operands=[immediate("v")],
                groups=["JUMP"],
            ),
            rule(
                "shadow",
                "11100000 x:4 y:4",
                match={"tail_mode": "SOFT", "constrain": {"ea": "ea.predec"}},
                operands=[immediate("x", "R"), immediate("y", "W")],
                groups=["JUMP"],
            ),
            rule(
                "other",
                "................",
                fallback=True,
                match={"tail_mode": "SOFT"},
                insn="M68K_INS_RTS",
                groups=["JUMP"],
            ),
        ]
        wide = rule(
            "wide",
            "val:32",
            match={"tail_mode": "HARD", "constrain": {"val": "one"}},
        )
        operand_types = json.loads(
            (SPEC_DIR / "operand_types.json").read_text(encoding="utf-8")
        )["operand_types"]
        bit_sets = {
            "two": {"bits": 2, "values": {"two": "10"}},
            "one": {"bits": 32, "values": {"one": "0" * 31 + "1"}},
            "fmt3": {
                "bits": 3,
                "values": {"a": "001", "b": "010", "c": "101"},
            },
        }
        sw_rules = [
            rule(
                f"sw_{i}",
                f"00000 fmt:3 00000 {i:03b}",
                match={"tail_mode": "SOFT", "constrain": {"fmt": "fmt3"}},
                operands=[immediate("fmt", "R"), immediate(str(i), "W")],
            )
            for i in range(6)
        ] + [
            rule(
                "sw_fb",
                "................",
                fallback=True,
                match={"tail_mode": "SOFT"},
                insn="M68K_INS_RTS",
            )
        ]
        spec = load_spec(
            rule(
                "immediates",
                features={"any": ["CF_ISA_A"]},
                operands=[immediate("-1", "R"), immediate("0x10000", "W")],
                print="$0 /* $1 */",
            ),
            rule("named_size", "01110000 size:8", operands=[immediate("size")]),
            rule("ea_ref", "1111010100 ea:6", operands=["R:ea.any(ea, 2)"]),
            rule(
                "ea_reg",
                "00 r:3 ..... ea:6",
                insn="M68K_INS_ADD",
                operands=["R:ea.any(ea, 2)", "W:dreg(r)"],
            ),
            rule(
                "ea_ea",
                "10 .. dst:6 ea:6",
                insn="M68K_INS_MOVE",
                operands=["R:ea.any(ea, 2)", "W:ea.alterable(dst, 2)"],
            ),
            rule("gated", "1111111111111110", features={"any": ["040"]}),
            rule(
                "hard",
                "1111010000000000",
                "0010010000000000",
                "0000000000000000",
                match={"tail_mode": "HARD"},
                groups=["JUMP"],
            ),
            rule(
                "hard_first",
                "1111010000000001",
                "00000000",
                "00000001",
                match={"tail_mode": "HARD_FIRST"},
                groups=["JUMP"],
            ),
            rule(
                "reject", "1111111111111111", fallback=True, invalid_action="UNDECODED"
            ),
            tables=tables,
            features=features,
            operand_types=operand_types,
            bit_sets=bit_sets,
            rule_groups=[
                {
                    "prefix_units": ["1111001000 ea:6"],
                    "tail_mode": "SOFT",
                    "rules": cmd,
                },
                {
                    "prefix_units": ["1111001100000000"],
                    "tail_mode": "HARD",
                    "rules": [wide],
                },
                {
                    "prefix_units": ["1111011000000000"],
                    "tail_mode": "SOFT",
                    "rules": sw_rules,
                },
            ],
        )
        verified = build_and_verify(spec)
        self.assertEqual(len(verified.nodes), 1)
        source, _ = emit_disassembler_inc(spec, verified)
        self.assertIn("g_m68k_nodes[]", source)
        self.assertIn("g_m68k_sub_refs[]", source)
        self.assertIn("g_m68k_field_checks[]", source)
        self.assertIn("g_m68k_feat_gates[]", source)
        module = ROOT / "arch/M68K"
        with TemporaryDirectory() as temp:
            work = Path(temp)
            # Resolve the decoder's quoted include against this fixture, not the checkout.
            shutil.copyfile(module / "M68KDisassembler.c", work / "M68KDisassembler.c")
            (work / "M68KGenDisassembler.inc").write_text(source, encoding="utf-8")
            shutil.copyfile(module / "M68KInstPrinter.c", work / "M68KInstPrinter.c")
            (work / "M68KGenPrintTables.inc").write_text(
                emit_print_tables_inc(spec), encoding="utf-8"
            )
            compiler = [
                cc,
                "-std=c99",
                "-I",
                ROOT,
                "-I",
                ROOT / "include",
                "-I",
                module,
            ]
            exe = work / "decode.exe"
            sources = [
                "M68KDisassembler.c",
                ROOT / "MCInst.c",
                ROOT / "MCInstrDesc.c",
                Path(__file__).with_suffix(".c").resolve(),
            ]
            for diet in (False, True):
                with self.subTest(diet=diet):
                    flags = [*compiler, "-DCAPSTONE_DIET"] if diet else compiler
                    subprocess.run(
                        [*flags, "-fsyntax-only", "M68KInstPrinter.c"],
                        cwd=work,
                        check=True,
                    )
                    subprocess.run([*flags, *sources, "-o", exe], cwd=work, check=True)
                    subprocess.run([exe], cwd=work, check=True)

    def test_emit_print_tables_enum_names_and_print_ops(self):
        spec = load_spec(
            rule(
                "custom_print",
                "0100111001110001",
                operands=["R:imm(1)", "W:imm(2)"],
                print="$0:cache, $1",
            ),
            operand_types={"imm": {"call": "decode_imm_val(v)"}},
            enum_names={
                "insn": {
                    "c_name": "s_test_insns",
                    "strip_prefix": "M68K_INS_",
                },
                "group": {
                    "c_name": "s_test_groups",
                    "kind": "name_map",
                    "strip_prefix": "M68K_GRP_",
                    "invalid": "M68K_GRP_INVALID",
                },
            },
        )
        out = emit_print_tables_inc(spec)
        self.assertIn("#ifdef M68K_GEN_PRINT_OPS", out)
        self.assertIn("m68k_gen_print_operands", out)
        self.assertIn("printCacheName(O, MI, ext, &ext->operands[0]);", out)
        self.assertIn("static const char *const s_cache_names[] = {", out)
        self.assertIn("static const char *const s_test_insns[] = {", out)
        self.assertIn('"fseq"', out)
        self.assertIn("static const name_map s_test_groups[] = {", out)
        self.assertIn("{ M68K_GRP_INVALID, NULL },", out)
        self.assertIn('{ M68K_GRP_JUMP, "jump" },', out)

    @staticmethod
    def _mini_target(unit_bits, endian):
        mini_header = """\
#ifndef MINI_RISC_H
#define MINI_RISC_H

#include <stdint.h>

typedef enum mini_insn {
\tMINI_INS_INVALID = 0,
\tMINI_INS_ADD,
\tMINI_INS_SUB,
\tMINI_INS_ADDI,
\tMINI_INS_LW,
\tMINI_INS_SW,
\tMINI_INS_MUL,
\tMINI_INS_LUI64,
\tMINI_INS_ENDING,
} mini_insn;

typedef enum mini_group {
\tMINI_GRP_INVALID = 0,
\tMINI_GRP_MEM,
\tMINI_GRP_ENDING,
} mini_group;

typedef enum mini_imm {
\tMINI_IMM_HIGH = 0x10000,
} mini_imm;

typedef uint32_t mini_feat_mask;
#define MINI_FEAT_BASE (1u << 0)
#define MINI_FEAT_M    (1u << 1)

typedef struct mini_op {
\tuint8_t is_imm;
\tuint32_t val;
} mini_op;

typedef struct mini_detail {
\tuint8_t op_count;
\tmini_op operands[4];
} mini_detail;

#endif
"""

        mini_arch = {
            "target": {
                "prefix": "MINI",
                "c_prefix": "mini",
                "detail_type": "mini_detail",
                "op_type": "mini_op",
                "feature_type": "mini_feat_mask",
                "operands_field": "operands",
                "operand_capacity": 4,
                "init_fn": "mini_init_insn",
                "reject_invalid_fn": "mini_reject_invalid",
                "fallback_fn": "mini_emit_word",
            },
            "encoding": {
                "unit_bits": unit_bits,
                "endian": endian,
            },
            "header": "mini_risc.h",
            "enums": {
                "insn": "mini_insn",
                "group": "mini_group",
                "imm": "mini_imm",
            },
            "features": {
                "bits": {
                    "BASE": "MINI_FEAT_BASE",
                    "M": "MINI_FEAT_M",
                },
                "profiles": {
                    "base": ["BASE"],
                    "base_m": ["BASE", "M"],
                },
            },
            "groups": {
                "MEM": "MINI_GRP_MEM",
            },
            "includes": ["isa.json"],
        }

        return mini_header, mini_arch

    def test_generated_32bit_le_risc_decoder(self):
        mini_isa = {
            "operand_types": {
                "reg": {"call": "dec_reg(r)"},
                "imm": {"call": "dec_imm(v)"},
                "outer": {
                    "bits": 8,
                    "cases": {
                        "all": {"pattern": "n:8", "call": "mini_decode_inner(n)"}
                    },
                },
                "inner": {
                    "bits": 8,
                    "cases": {"all": {"pattern": "n:8", "call": "dec_imm(n)"}},
                },
            },
            "instructions": [
                {
                    "id": "const",
                    "match": "0000000000000000 x:8 00001011",
                    "insn": "MINI_INS_ADDI",
                    "operands": ["R:outer(x)", "R:imm(MINI_IMM_HIGH)"],
                },
                {
                    "id": "add",
                    "match": "0000000 rs2:5 rs1:5 000 rd:5 0110011",
                    "insn": "MINI_INS_ADD",
                    "size": 4,
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:reg(rs2)"],
                },
                {
                    "id": "sub",
                    "match": "0100000 rs2:5 rs1:5 000 rd:5 0110011",
                    "insn": "MINI_INS_SUB",
                    "size": 4,
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:reg(rs2)"],
                },
                {
                    "id": "mul",
                    "match": "0000001 rs2:5 rs1:5 000 rd:5 0110011",
                    "features": {"any": ["M"]},
                    "insn": "MINI_INS_MUL",
                    "size": 4,
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:reg(rs2)"],
                },
                {
                    "id": "div",
                    "match": "0000001 rs2:5 rs1:5 100 rd:5 0110011",
                    "features": {"any": ["M"]},
                    "invalid_action": "FALLBACK",
                    "insn": "MINI_INS_MUL",
                    "size": 4,
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:reg(rs2)"],
                },
                {
                    "id": "addi",
                    "match": "imm12:12 rs1:5 000 rd:5 0010011",
                    "insn": "MINI_INS_ADDI",
                    "size": 4,
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:imm(imm12)"],
                },
                {
                    "id": "lw",
                    "match": "imm12:12 rs1:5 010 rd:5 0000011",
                    "insn": "MINI_INS_LW",
                    "size": 4,
                    "groups": ["MEM"],
                    "operands": ["W:reg(rd)", "R:reg(rs1)", "R:imm(imm12)"],
                },
                {
                    "id": "sw",
                    "match": "imm12[11:5] rs2:5 rs1:5 010 imm12[4:0] 0100011",
                    "insn": "MINI_INS_SW",
                    "size": 4,
                    "groups": ["MEM"],
                    "operands": ["R:reg(rs2)", "R:reg(rs1)", "R:imm(imm12)"],
                },
                {
                    "id": "lui64",
                    "match": {
                        "units": [
                            "00000000000000000000 rd:5 1111111",
                            "imm32:32",
                        ],
                        "tail_mode": "SOFT",
                    },
                    "insn": "MINI_INS_LUI64",
                    "size": 8,
                    "operands": ["W:reg(rd)", "R:imm(imm32)"],
                },
            ],
        }

        self._run_mini(mini_isa, self._RISC_CHECKS)

    def _dispatch_cases(self, rules, cases, unit_bits=32, bit_sets=None):
        checks = []
        for data, feat, size, opcode in cases:
            raw = bytes.fromhex(data)
            buf = "".join(f"\\x{b:02x}" for b in raw)
            checks.append(
                f'\tCHECK(run_one((const uint8_t *)"{buf}", {len(raw)}, '
                f"MINI_FEAT_{feat}, &mi, &det, &cdet) == {size});"
            )
            checks.append(f"\tCHECK(mi.Opcode == MINI_INS_{opcode});")
            if opcode == "INVALID":
                checks.append(f"\tCHECK(det.op_count == {int(size > 0)});")
        self._run_mini(
            {"instructions": rules, "bit_sets": bit_sets or {}},
            "\n".join(checks),
            unit_bits=unit_bits,
            endian="big" if unit_bits == 16 else "little",
        )

    def test_predicates_at_root_and_around_feature_gate(self):
        base = "0" * 24 + " x:8"
        rules = [
            rule(
                "a",
                base,
                "11111111",
                insn="MINI_INS_LUI64",
                match={"constrain": {"x": "lo"}},
            ),
            rule("b", base, insn="MINI_INS_ADD", match={"constrain": {"x": "hi"}}),
            rule(
                "first",
                "0" * 23 + "1 x:8",
                "y:8",
                "z:8",
                insn="MINI_INS_MUL",
                features={"any": ["M"]},
                invalid_action="FALLBACK",
                match={
                    "tail_mode": "HARD_FIRST",
                    "constrain": {"x": "lo", "y": "hi", "z": "lo"},
                },
            ),
            rule("other", "." * 32, fallback=True, insn="MINI_INS_SUB"),
        ]
        self._dispatch_cases(
            rules,
            [
                ("02000000", "BASE", 4, "ADD"),
                ("02000000ff", "BASE", 4, "ADD"),
                ("00000000ff", "BASE", 5, "LUI64"),
                ("00000000", "BASE", 0, "INVALID"),
                ("02010000", "BASE", 4, "SUB"),
                ("0001000000", "BASE", 0, "INVALID"),
                ("0001000002", "BASE", 4, "SUB"),
                ("0001000002", "M", 4, "INVALID"),
                ("000100000203", "M", 4, "INVALID"),
                ("000100000201", "M", 6, "MUL"),
            ],
            bit_sets={
                "lo": {"bits": 8, "values": {"v": "0000000."}},
                "hi": {"bits": 8, "values": {"v": "0000001."}},
            },
        )

    def test_split_predicate_precedes_feature_gate(self):
        self._dispatch_cases(
            [
                rule(
                    "split",
                    "0010000 v[1]",
                    "0000000 v[0]",
                    "11111111",
                    insn="MINI_INS_MUL",
                    features={"any": ["M"]},
                    match={"tail_mode": "HARD_FIRST", "constrain": {"v": "two"}},
                ),
                rule("other", "." * 8, fallback=True, insn="MINI_INS_SUB"),
            ],
            [
                ("2000ff", "BASE", 0, "INVALID"),
                ("2101ff", "BASE", 0, "INVALID"),
                ("2100", "BASE", 1, "SUB"),
                ("2100", "M", 0, "INVALID"),
                ("2100ff", "M", 3, "MUL"),
            ],
            unit_bits=8,
            bit_sets={"two": {"bits": 2, "values": {"two": "10"}}},
        )

    def test_hard_abort_survives_root_switch(self):
        for count in (4, 5):
            with self.subTest(count=count):
                rules = [
                    rule("one", f"{1:032b}", "00000000", insn="MINI_INS_LUI64"),
                    *(
                        rule(f"op{i}", f"{i:032b}", insn="MINI_INS_ADD")
                        for i in range(2, count + 1)
                    ),
                    rule("other", "." * 32, fallback=True, insn="MINI_INS_SUB"),
                ]
                self._dispatch_cases(
                    rules,
                    [
                        ("01000000", "BASE", 0, "INVALID"),
                        ("0100000001", "BASE", 0, "INVALID"),
                        ("0100000000", "BASE", 5, "LUI64"),
                        ("02000000", "BASE", 4, "ADD"),
                        ("08000000", "BASE", 4, "SUB"),
                    ],
                )

    def test_switch_remainder_and_truncated_fallback(self):
        root = "0001001000110100"
        soft = {"tail_mode": "SOFT"}
        for count in (4, 5):
            with self.subTest(count=count):
                rules = [
                    *(
                        rule(
                            f"a{i}", root, f"{i:016b}", match=soft, insn="MINI_INS_ADD"
                        )
                        for i in range(count)
                    ),
                    rule(
                        "z",
                        root,
                        "10101010",
                        match=soft,
                        insn="MINI_INS_SUB",
                        invalid_action="FALLBACK",
                    ),
                    rule(
                        "gated",
                        "0" * 16,
                        features={"any": ["M"]},
                        insn="MINI_INS_MUL",
                        invalid_action="FALLBACK",
                    ),
                ]
                self._dispatch_cases(
                    rules,
                    [
                        ("12349900", "BASE", 0, "INVALID"),
                        ("1234aa", "BASE", 3, "SUB"),
                        ("12340001", "BASE", 4, "ADD"),
                        ("00", "BASE", 0, "INVALID"),
                        ("0000", "BASE", 2, "INVALID"),
                        ("0000", "M", 2, "MUL"),
                    ],
                    unit_bits=16,
                )

    _MINI_HARNESS = """\
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mini_risc.h"
#include "bstream.h"

typedef struct cs_detail {
\tuint8_t groups[8];
\tuint8_t groups_count;
} cs_detail;

typedef struct cs_insn {
\tcs_detail *detail;
} cs_insn;

typedef struct MCInst {
\tunsigned Opcode;
\tunsigned flags;
\tcs_insn *flat_insn;
} MCInst;

#define MINI_GEN_PRELUDE
#include "MiniGenDisassembler.inc"
#undef MINI_GEN_PRELUDE

static mini_detail *mini_init_insn(mini_disasm_ctx *ctx, int opcode, int count,
\t\t\t\t   int size)
{
\t(void)size;
\tctx->inst->Opcode = (unsigned)opcode;
\tctx->detail->op_count = (uint8_t)count;
\treturn ctx->detail;
}

static void mini_reject_invalid(mini_disasm_ctx *ctx)
{
\tctx->inst->Opcode = MINI_INS_INVALID;
\tctx->stream.pos = 0;
}

void mini_emit_word(mini_disasm_ctx *ctx, uint32_t u0)
{
\tmini_detail *d = mini_init_insn(ctx, MINI_INS_INVALID, 1, 4);
\td->operands[0].is_imm = 1;
\td->operands[0].val = u0;
}

bool dec_reg(mini_disasm_ctx *ctx, mini_op *op, uint32_t r)
{
\t(void)ctx;
\top->is_imm = 0;
\top->val = r;
\treturn true;
}

bool dec_imm(mini_disasm_ctx *ctx, mini_op *op, uint32_t v)
{
\t(void)ctx;
\top->is_imm = 1;
\top->val = v;
\treturn true;
}

#include "MiniGenDisassembler.inc"

void put_le32(uint8_t *dst, uint32_t v)
{
\tdst[0] = (uint8_t)v;
\tdst[1] = (uint8_t)(v >> 8);
\tdst[2] = (uint8_t)(v >> 16);
\tdst[3] = (uint8_t)(v >> 24);
}

#define CHECK(expr) \\
\tdo { \\
\t\tif (!(expr)) { \\
\t\t\tfprintf(stderr, "line %d: %s\\n", __LINE__, #expr); \\
\t\t\treturn 1; \\
\t\t} \\
\t} while (0)

static size_t run_one(const uint8_t *buf, size_t len, mini_feat_mask feats,
\t\t      MCInst *mi, mini_detail *det, cs_detail *cdet)
{
\tcs_insn flat = { .detail = cdet };
\tmini_disasm_ctx ctx;
\tmemset(mi, 0, sizeof(*mi));
\tmemset(det, 0, sizeof(*det));
\tmemset(cdet, 0, sizeof(*cdet));
\tmi->flat_insn = &flat;
\tmemset(&ctx, 0, sizeof(ctx));
\tctx.stream.code = buf;
\tctx.stream.code_len = len;
\tctx.stream.pos = 0;
\tctx.stream.big_endian = MINI_STREAM_BIG_ENDIAN != 0;
\tctx.inst = mi;
\tctx.detail = det;
\tctx.features = feats;
\tmini_gen_disassemble(&ctx);
\treturn ctx.stream.pos;
}

int main(void)
{
\tMCInst mi;
\tmini_detail det;
\tcs_detail cdet;
"""

    _RISC_CHECKS = """\
\tuint8_t buf[8];
\tput_le32(buf, 0x2a0bu);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_ADDI && det.op_count == 2);
\tCHECK(det.operands[0].val == 42 && det.operands[1].val == 0x10000u);

\t/* add r3, r1, r2 */
\tput_le32(buf, (2u << 20) | (1u << 15) | (3u << 7) | 51u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_ADD && det.op_count == 3);
\tCHECK(det.operands[0].val == 3 && det.operands[1].val == 1 &&
\t      det.operands[2].val == 2);

\t/* sub r5, r4, r6 */
\tput_le32(buf, (32u << 25) | (6u << 20) | (4u << 15) | (5u << 7) | 51u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_SUB && det.operands[0].val == 5);

\t/* mul r7, r2, r3: succeeds with MINI_FEAT_M, default UNDECODED on BASE */
\tput_le32(buf, (1u << 25) | (3u << 20) | (2u << 15) | (7u << 7) | 51u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE | MINI_FEAT_M, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_MUL && det.operands[0].val == 7);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 0);
\tCHECK(mi.Opcode == MINI_INS_INVALID);

\t/* div r7, r2, r3: explicit invalid_action=FALLBACK emits fallback word on BASE */
\tput_le32(buf, (1u << 25) | (3u << 20) | (2u << 15) | (4u << 12) | (7u << 7) | 51u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE | MINI_FEAT_M, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_MUL && det.operands[0].val == 7);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_INVALID && det.op_count == 1 &&
\t      det.operands[0].val == ((1u << 25) | (3u << 20) | (2u << 15) | (4u << 12) | (7u << 7) | 51u));

\t/* lw r8, 36(r9) -> group MINI_GRP_MEM */
\tput_le32(buf, (36u << 20) | (9u << 15) | (2u << 12) | (8u << 7) | 3u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_LW && det.operands[2].val == 36u);
\tCHECK(cdet.groups_count == 1 && cdet.groups[0] == MINI_GRP_MEM);

\t/* sw r10, 291(r11) (split imm12) */
\tput_le32(buf, ((291u >> 5) << 25) | (10u << 20) | (11u << 15) |
\t\t      (2u << 12) | ((291u & 31u) << 7) | 35u);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 4);
\tCHECK(mi.Opcode == MINI_INS_SW && det.operands[0].val == 10 &&
\t      det.operands[1].val == 11 && det.operands[2].val == 291u);

\t/* lui64 r12, 0xdeadbeef (8 bytes LE); 4-byte truncated input -> UNDECODED */
\tput_le32(buf, (12u << 7) | 127u);
\tput_le32(buf + 4, 0xdeadbeefu);
\tCHECK(run_one(buf, 8, MINI_FEAT_BASE, &mi, &det, &cdet) == 8);
\tCHECK(mi.Opcode == MINI_INS_LUI64 && det.operands[0].val == 12 &&
\t      det.operands[1].val == 0xdeadbeefu);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 0);

\t/* Unmatched opcode & 2-byte truncated input -> UNDECODED (no fallback) */
\tput_le32(buf, 0xffffffffu);
\tCHECK(run_one(buf, 4, MINI_FEAT_BASE, &mi, &det, &cdet) == 0);
\tCHECK(run_one(buf, 2, MINI_FEAT_BASE, &mi, &det, &cdet) == 0);
"""

    def _run_mini(self, mini_isa, checks, unit_bits=32, endian="little"):
        cc = shutil.which("cc") or shutil.which("clang")
        if not cc:
            self.skipTest("requires a C99 compiler")
        mini_header, mini_arch = self._mini_target(unit_bits, endian)
        harness_c = self._MINI_HARNESS + checks + "\n\treturn 0;\n}\n"
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "mini_risc.h").write_text(mini_header, encoding="utf-8")
            (work / "arch.json").write_text(json.dumps(mini_arch), encoding="utf-8")
            (work / "isa.json").write_text(json.dumps(mini_isa), encoding="utf-8")

            spec = load_arch_spec(work / "arch.json", work)
            verified = build_and_verify(spec)
            source, _ = emit_disassembler_inc(spec, verified)

            (work / "MiniGenDisassembler.inc").write_text(source, encoding="utf-8")
            (work / "harness.c").write_text(harness_c, encoding="utf-8")
            exe = work / "mini_risc.exe"
            subprocess.run(
                [
                    cc,
                    "-std=c99",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I",
                    work,
                    "-I",
                    ROOT,
                    "-I",
                    ROOT / "include",
                    "harness.c",
                    "-o",
                    exe,
                ],
                cwd=work,
                check=True,
            )
            subprocess.run([exe], cwd=work, check=True)
