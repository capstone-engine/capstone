import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from .pattern import extract_field_py
from .spec import load_arch_spec
from .test_support import load_spec, pattern_type, rule


class SpecValidationTests(unittest.TestCase):
    def test_sparse_index_domain_can_still_exceed_bounds(self):
        tables = {
            "pload_rw": {
                "kind": "array",
                "c_name": "s_pload_lut",
                "value_type": "insn",
                "entries": ["M68K_INS_PLOADW", "M68K_INS_PLOADR"],
            }
        }
        choices = ({"table": "pload_rw"}, {"enum_offset": "M68K_INS_PBCS"})
        for expr in choices:
            with self.subTest(expr=expr):
                lookup = rule(
                    "lookup",
                    match={
                        "units": ["00000000000000 cc:2"],
                        "constrain": {"cc": "sparse"},
                    },
                    insn={**expr, "index": "cc"},
                )
                with self.assertRaisesRegex(
                    ValueError, r":lookup: .*index 'cc' can reach 3, out of bounds"
                ):
                    load_spec(
                        lookup,
                        operand_types={"sparse": pattern_type(2, "00", "11")},
                        tables=tables,
                    )

    def test_insn_table_requires_instruction_elements(self):
        table = {
            "kind": "array",
            "c_name": "s_lookup",
            "value_type": "reg",
            "entries": ["M68K_REG_D0", "M68K_REG_D1"],
        }
        lookup = rule(
            "lookup", "000000000000000 i:1", insn={"table": "lookup", "index": "i"}
        )
        with self.assertRaisesRegex(ValueError, r"lookup.*must contain insn elements"):
            load_spec(lookup, tables={"lookup": table})
        with self.assertRaisesRegex(ValueError, r"unknown enum 'M68K_REG_D0'"):
            load_spec(lookup, tables={"lookup": {**table, "value_type": "insn"}})

    def test_instruction_expressions_and_names_use_proven_c_values(self):
        arch = {
            "target": {"prefix": "TINY", "c_prefix": "tiny", "operand_capacity": 0},
            "encoding": {"unit_bits": 16, "endian": "big"},
            "header": "tiny.h",
            "enums": {"insn": "tiny_insn", "reg": "tiny_reg"},
            "features": {"bits": {}},
            "includes": ["rules.json"],
        }
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tiny.h").write_text(
                "#define OPAQUE(x, y) ((x) + (y))\n"
                "typedef enum tiny_insn {\n"
                "    TINY_ZERO, TINY_A = 4, TINY_B = 9, TINY_C,\n"
                "    TINY_UPPER = 0xfffeu, TINY_MAX, TINY_WIDE = 0x10000u,\n"
                "    TINY_OPAQUE = OPAQUE(20, 22), TINY_NEXT,\n"
                "    TINY_RESET = 020, TINY_NEG = -1, TINY_WRAP, TINY_ENDING,\n"
                "} tiny_insn;\n"
                "typedef enum tiny_reg {\n"
                "    TINY_REG_WIDE = 0x10000u, TINY_REG_OPAQUE = OPAQUE(20, 22),\n"
                "} tiny_reg;\n",
                encoding="utf-8",
            )
            path = root / "arch.json"

            def load(instruction, kind=None, *, entries=None):
                enum_names = {"insn": {"c_name": "names", "kind": kind}} if kind else {}
                path.write_text(
                    json.dumps({**arch, "enum_names": enum_names}), encoding="utf-8"
                )
                definitions = {
                    "instructions": [instruction],
                    "operand_types": {
                        "sparse": pattern_type(2, "00", "10"),
                        "one": pattern_type(1, "1"),
                    },
                }
                if entries is not None:
                    definitions["tables"] = {
                        "lookup": {
                            "kind": "array",
                            "c_name": "lookup",
                            "value_type": "insn",
                            "entries": entries,
                        }
                    }
                (root / "rules.json").write_text(
                    json.dumps(definitions), encoding="utf-8"
                )
                return load_arch_spec(path, root)

            fixed = rule(
                "fixed", insn="TINY_B", post="mark(TINY_REG_WIDE, TINY_REG_OPAQUE)"
            )
            spec = load(fixed, "name_map")
            self.assertEqual(spec.enum_names["insn"].kind, "name_map")
            self.assertEqual(spec.enum_values["TINY_A"], 4)
            self.assertEqual(spec.enum_values["TINY_C"], 10)
            self.assertEqual(spec.enum_values["TINY_WIDE"], 0x10000)
            self.assertEqual(spec.enum_values["TINY_RESET"], 16)
            self.assertEqual(spec.enum_values["TINY_NEG"], -1)
            self.assertTrue({"TINY_OPAQUE", "TINY_NEXT"} <= spec.all_enum_symbols)
            self.assertTrue({"TINY_OPAQUE", "TINY_NEXT"}.isdisjoint(spec.enum_values))

            with self.assertRaisesRegex(
                ValueError, r"positional array requires 'TINY_A' to be 1, got 4"
            ):
                load(fixed, "array")
            for base, error in (
                ("TINY_B", None),
                ("TINY_UPPER", None),
                ("TINY_A", r"out of bounds for 1 contiguous values"),
                ("TINY_OPAQUE", r"cannot prove numeric value"),
                ("TINY_MAX", r"65536.*out of range for uint16_t"),
                ("TINY_NEG", r"-1.*out of range for uint16_t"),
            ):
                with self.subTest(base=base):
                    lookup = rule(
                        "offset",
                        "000000000000000 i:1",
                        match={"constrain": {"i": "one"}} if base == "TINY_NEG" else {},
                        insn={"enum_offset": base, "index": "i"},
                    )
                    if error is None:
                        self.assertEqual(
                            load(lookup).rules[0].insn_expr.kind, "enum_offset"
                        )
                    else:
                        with self.assertRaisesRegex(ValueError, error):
                            load(lookup)

            lookup = rule(
                "table",
                "00000000000000 i:2",
                match={"constrain": {"i": "sparse"}},
                insn={"table": "lookup", "index": "i"},
            )
            for symbol in ("TINY_ZERO", "TINY_MAX"):
                self.assertEqual(
                    load(rule("fixed", insn=symbol)).rules[0].insn_expr.value, symbol
                )
            spec = load(
                lookup, entries=["TINY_ZERO", "TINY_OPAQUE", "TINY_MAX", "TINY_WIDE"]
            )
            self.assertEqual(spec.rules[0].insn_expr.kind, "table")

            for symbol, error in (
                ("TINY_WIDE", r"65536.*out of range for uint16_t"),
                ("TINY_NEG", r"-1.*out of range for uint16_t"),
                ("TINY_NEXT", r"cannot prove numeric value"),
            ):
                with self.subTest(symbol=symbol, kind="fixed"):
                    with self.assertRaisesRegex(ValueError, error):
                        load(rule("fixed", insn=symbol))
                with self.subTest(symbol=symbol, kind="table"):
                    with self.assertRaisesRegex(ValueError, error):
                        load(lookup, entries=["TINY_ZERO", "TINY_MAX", symbol])

    def test_register_map_normalizes_and_validates_integer_keys(self):
        table = {
            "kind": "map",
            "c_name": "lookup",
            "value_type": "reg",
            "default": "M68K_REG_INVALID",
        }
        for keys, value, error in (
            (("1", "0x1"), "M68K_REG_D0", r"duplicate integer key '0x1'"),
            (("-1",), "M68K_REG_D0", r"key '-1' out of range"),
            (("0x10000",), "M68K_REG_D0", r"out of range for uint16_t"),
            (("unknown",), "M68K_REG_D0", r"invalid integer key 'unknown'"),
            (("0",), "M68K_REG_UNKNOWN", r"unknown enum 'M68K_REG_UNKNOWN'"),
        ):
            with self.subTest(keys=keys, value=value):
                with self.assertRaisesRegex(ValueError, error):
                    load_spec(
                        tables={
                            "regs": {**table, "entries": dict.fromkeys(keys, value)}
                        }
                    )

        spec = load_spec(
            tables={
                "regs": {
                    **table,
                    "entries": {"0x001": "M68K_REG_D0", "2": "M68K_REG_D1"},
                }
            }
        )
        self.assertEqual(
            spec.tables["regs"].raw["entries"], {"1": "M68K_REG_D0", "2": "M68K_REG_D1"}
        )

    def test_split_constraint_across_units(self):
        opcode = rule(
            "split_constraint",
            match={
                "units": ["010011100111000 cc[1]", "....... cc[0]"],
                "constrain": {"cc": "low"},
                "tail_mode": "SOFT",
            },
        )
        operand_types = {"low": pattern_type(2, "0.")}
        spec = load_spec(opcode, operand_types=operand_types)
        binding, set_name = spec.rules[0].constrain[0]
        allowed = spec.type_sets[set_name].values
        self.assertIn(extract_field_py(binding, {0: 0, 1: 1}), allowed)
        self.assertNotIn(extract_field_py(binding, {0: 1, 1: 0}), allowed)

    def test_rule_group_variants_and_actions(self):
        spec = load_spec(
            operand_types={"dreg": {"call": "decode_dreg(r)"}},
            rule_groups=[
                {
                    "features": {"any": ["030"]},
                    "rules": [
                        {
                            "id": "feat_only_fb",
                            "match": "1111 0000 00 000001",
                            "action": "FALLBACK",
                        },
                        {
                            "id": "feat_only_undef",
                            "match": "1111 0000 00 000010",
                            "action": "UNDECODED",
                        },
                    ],
                },
                {
                    "prefix_units": ["1111 0010 00 r:6"],
                    "tail_mode": "SOFT",
                    "variants": [
                        {
                            "name": "op_a",
                            "op": "0001",
                            "insn": "M68K_INS_NOP",
                            "features": {"any": ["020"]},
                            "access": ["R", "W"],
                        },
                        {
                            "name": "op_b",
                            "op": "0010",
                            "insn": "M68K_INS_RTS",
                            "post": "post_hook()",
                            "access": ["NONE", "R"],
                        },
                    ],
                    "rules": [
                        {
                            "id": "v_{name}",
                            "match": "0000 0000 0000 {op}",
                            "insn": "{insn}",
                            "operands": ["dreg(0)", "dreg(1)"],
                        }
                    ],
                },
            ],
        )
        by_id = {r.rule_id: r for r in spec.rules}
        self.assertEqual(by_id["feat_only_fb"].action_kind, "fallback")
        self.assertEqual(by_id["feat_only_fb"].req_features, ("030",))
        self.assertEqual(by_id["feat_only_fb"].invalid_action, "UNDECODED")
        self.assertEqual(by_id["feat_only_undef"].action_kind, "none")
        self.assertEqual(by_id["feat_only_undef"].invalid_action, "UNDECODED")
        self.assertEqual(by_id["v_op_a"].req_features, ("020",))
        self.assertEqual(by_id["v_op_a"].invalid_action, "UNDECODED")
        self.assertEqual(by_id["v_op_a"].op_access, 0x9)
        self.assertEqual(by_id["v_op_b"].op_access, 0x4)
        self.assertIsNotNone(by_id["v_op_b"].post_call)

        explicit_fb = load_spec(
            rule("explicit_fb", invalid_action="FALLBACK", insn="M68K_INS_NOP")
        ).rules[0]
        self.assertEqual(explicit_fb.invalid_action, "FALLBACK")

        with self.assertRaisesRegex(ValueError, r"invalid action 'BOGUS'"):
            load_spec(rule("bad_act", action="BOGUS"))

        with self.assertRaisesRegex(ValueError, r"variant access length"):
            load_spec(
                operand_types={"dreg": {"call": "decode_dreg(r)"}},
                rule_groups=[
                    {
                        "variants": [{"name": "x", "access": ["R"]}],
                        "rules": [
                            {
                                "id": "{name}",
                                "match": "0000000000000000",
                                "insn": "M68K_INS_NOP",
                                "operands": ["dreg(0)", "dreg(1)"],
                            }
                        ],
                    }
                ],
            )

    def test_match_offset_must_fit_in_the_stream_fetch(self):
        oversized = rule("oversized", "." * 16, *(["." * 32] * 65))
        with self.assertRaisesRegex(ValueError, "oversized.*8-bit stream offset"):
            load_spec(oversized)

    def test_declarative_operand_capacity_and_explicit_access(self):
        accesses = ["R", "W", "RW", "NONE", "W", "RW"]
        ops = [f"{a}:dreg(0)" for a in accesses]
        operand_types = {"dreg": {"call": "decode_dreg(r)"}}
        with self.assertRaisesRegex(
            ValueError, r":registers: .*exceeds operand capacity 6"
        ):
            load_spec(
                rule("registers", operands=[*ops, ops[0]]),
                operand_types=operand_types,
            )

        parsed = load_spec(
            rule("registers", operands=ops), operand_types=operand_types
        ).rules[0]
        self.assertEqual((parsed.op_count, parsed.op_access), (6, 0xE39))

        with self.assertRaisesRegex(ValueError, r"explicit operand access prefix"):
            load_spec(
                rule("missing_acc", operands=["dreg(0)"]),
                operand_types=operand_types,
            )

    def test_operand_string_bound_constants_and_legacy_rejection(self):
        operand_types = {
            "dreg": {"call": "decode_dreg(r)"},
            "fpu_packed": {"call": "decode_fpu_ea(ea, 3)"},
            "ccr": {"call": "decode_fixed_reg(M68K_REG_CCR)"},
            "ea": {
                "bits": 6,
                "cases": {
                    "dn": {"pattern": "000 r:3", "call": "decode_dreg(r)"},
                    "an": {"pattern": "001 r:3", "call": "decode_areg(r)"},
                },
                "subsets": {"any": {"from": "*"}, "data": ["dn"]},
            },
        }
        spec = load_spec(
            rule(
                "bound_ops",
                match="0100111001 ea:6",
                operands=["R:fpu_packed(ea)", "W:ccr", "NONE:ea.any(ea)"],
            ),
            operand_types=operand_types,
        )
        calls = spec.rules[0].op_calls
        self.assertEqual(calls[0].decoder, "decode_fpu_ea")
        self.assertEqual(calls[0].args, ("ea", "3"))
        self.assertEqual(calls[1].decoder, "decode_fixed_reg")
        self.assertEqual(calls[1].args, ("M68K_REG_CCR",))
        self.assertEqual(spec.rules[0].constrain, ())

        with self.assertRaisesRegex(ValueError, r"does not have subsets"):
            load_spec(
                rule("atomic_subset", operands=["R:dreg.data(0)"]),
                operand_types=operand_types,
            )
        with self.assertRaisesRegex(ValueError, r"'handler' is not supported"):
            load_spec(rule("bad_handler", handler="decode_moves(ea, da, dir, 2)"))
        with self.assertRaisesRegex(ValueError, r"unknown argument symbol 'u0'"):
            load_spec(
                rule("raw_unit", operands=["R:dreg(u0)"]),
                operand_types=operand_types,
            )
        with self.assertRaisesRegex(ValueError, r"unknown key\(s\)"):
            load_spec(
                tables={
                    "legacy_map": {
                        "kind": "map",
                        "lookup_fn": "legacy_fn",
                        "value_type": "reg",
                        "default": "M68K_REG_INVALID",
                        "entries": {"0": "M68K_REG_D0"},
                    }
                }
            )
        with self.assertRaisesRegex(ValueError, r"oob_fill is no longer supported"):
            load_spec(arch_patch={"encoding": {"oob_fill": "0xaa"}})
        with self.assertRaisesRegex(
            ValueError, r"validate_insn_fn is no longer supported"
        ):
            load_spec(arch_patch={"target": {"validate_insn_fn": "val"}})
        with self.assertRaisesRegex(
            ValueError, r"emit_group_macros is no longer supported"
        ):
            load_spec(arch_patch={"features": {"emit_group_macros": ["M68040_PLUS"]}})

    def test_operand_type_and_enum_names_validation(self):
        with self.assertRaisesRegex(ValueError, r"cases 'a' and 'b' overlap"):
            load_spec(
                operand_types={
                    "bad": {
                        "bits": 2,
                        "cases": {
                            "a": {"pattern": "0.", "call": "decode_imm_val(0)"},
                            "b": {"pattern": ".1", "call": "decode_imm_val(1)"},
                        },
                    }
                }
            )

        ea_type = {
            "ea": {
                "bits": 6,
                "cases": {
                    "dn": {"pattern": "000 r:3", "call": "decode_dreg(r)"},
                    "an": {"pattern": "001 r:3", "call": "decode_areg(r)"},
                },
                "subsets": {"data": ["dn"]},
            }
        }
        spec = load_spec(
            rule(
                "auto_constrain",
                "0100111001 ea:6",
                operands=["R:ea.data(ea)", "W:ea.data(ea)"],
            ),
            operand_types=ea_type,
        )
        self.assertEqual(
            tuple(name for _, name in spec.rules[0].constrain), ("ea.data",)
        )

        with self.assertRaisesRegex(
            ValueError, r"conflicting operand type constraints"
        ):
            load_spec(
                rule(
                    "conflicting_constraints",
                    "0100111001 ea:6",
                    operands=["R:ea.data(ea)", "W:ea(ea)"],
                ),
                operand_types=ea_type,
            )

        with self.assertRaisesRegex(
            ValueError, r"constrained in both match\.constrain"
        ):
            load_spec(
                rule(
                    "dup_constrain",
                    match={
                        "units": ["0100111001 ea:6"],
                        "constrain": {"ea": "ea.data"},
                    },
                    operands=["R:ea.data(ea)"],
                ),
                operand_types=ea_type,
            )

        with self.assertRaisesRegex(ValueError, r"cannot constrain non-match field"):
            load_spec(
                rule("bad_ext", ext=["ea:6 .........."], operands=["R:ea.data(ea)"]),
                operand_types=ea_type,
            )

        with self.assertRaisesRegex(ValueError, r"enum_names\.bogus: unknown enum key"):
            load_spec(enum_names={"bogus": {"c_name": "s_bogus"}})
        with self.assertRaisesRegex(
            ValueError, r"enum_names\.insn: unknown invalid enum 'M68K_INS_NOPE'"
        ):
            load_spec(
                enum_names={
                    "insn": {
                        "c_name": "s_insns",
                        "invalid": "M68K_INS_NOPE",
                    }
                }
            )
        with self.assertRaisesRegex(
            ValueError, r"enum_names\.insn: unknown key\(s\) \['overrides'\]"
        ):
            load_spec(
                enum_names={
                    "insn": {
                        "c_name": "s_insns",
                        "overrides": {"M68K_INS_NOP": "nop"},
                    }
                }
            )

    def test_print_template_parsing_and_validation(self):
        operand_types = {"dreg": {"call": "decode_dreg(r)"}}
        spec = load_spec(
            rule(
                "fmt_a",
                "0100111001110001",
                operands=["R:dreg(0)", "W:dreg(1)"],
                print="$0:cache, $$ $1",
            ),
            rule(
                "fmt_b",
                "0100111001110010",
                operands=["R:dreg(0)", "W:dreg(1)"],
                print="$0:cache, $$ $1",
            ),
            operand_types=operand_types,
        )
        self.assertEqual(len(spec.print_formats), 1)
        self.assertEqual(spec.rules[0].print_fmt, 1)
        self.assertEqual(spec.rules[1].print_fmt, 1)
        self.assertEqual(spec.print_formats[0].tokens[1].text, ", $ ")

        with self.assertRaisesRegex(ValueError, r"out of range for op_count 1"):
            load_spec(
                rule("bad_idx", operands=["R:dreg(0)"], print="$0, $1"),
                operand_types=operand_types,
            )
        with self.assertRaisesRegex(ValueError, r"unknown print formatter 'nope'"):
            load_spec(
                rule("bad_fmt", operands=["R:dreg(0)"], print="$0:nope"),
                operand_types=operand_types,
            )
        with self.assertRaisesRegex(ValueError, r"invalid print placeholder"):
            load_spec(
                rule("bad_tok", operands=["R:dreg(0)"], print="$x"),
                operand_types=operand_types,
            )

    def test_unknown_feature_predicate_is_not_silently_dropped(self):
        with self.assertRaisesRegex(
            ValueError, r":cf_cp0bcbusy: unknown feature predicate 'all'"
        ):
            load_spec(rule("cf_cp0bcbusy", features={"all": ["CF_ISA_A"]}))

    def test_feature_implication_endpoints_and_transitive_order(self):
        bits = {
            name: f"CS_MODE_M68K_{name}"
            for name in ("CF_ISA_A", "CF_ISA_A_PLUS", "CF_ISA_B")
        }
        for implies, error in (
            ({"UNKNOWN": ["CF_ISA_A"]}, "unknown source feature 'UNKNOWN'"),
            ({"CF_ISA_A": ["UNKNOWN"]}, "unknown implied feature 'UNKNOWN'"),
        ):
            with self.subTest(implies=implies):
                with self.assertRaisesRegex(ValueError, rf"features\.implies.*{error}"):
                    load_spec(features={"bits": bits, "implies": implies})

        implies = {"CF_ISA_A_PLUS": ["CF_ISA_A"], "CF_ISA_B": ["CF_ISA_A_PLUS"]}
        spec = load_spec(features={"bits": bits, "implies": implies})
        self.assertEqual(
            spec.feature_implies["CF_ISA_B"], ["CF_ISA_A_PLUS", "CF_ISA_A"]
        )

    def test_widths_must_be_json_integers(self):
        for width, size in ((16.5, 16), (True, 1)):
            with self.subTest(width=width):
                with self.assertRaisesRegex(ValueError, r"encoding\.unit_bits"):
                    load_spec(arch_patch={"encoding": {"unit_bits": width}})
                with self.assertRaisesRegex(ValueError, r"encoding\.root_split_bits"):
                    load_spec(arch_patch={"encoding": {"root_split_bits": width}})
                with self.assertRaisesRegex(ValueError, r"bits must be an integer"):
                    operand = {**pattern_type(size, "0" * size), "bits": width}
                    load_spec(operand_types={"r": operand})
                with self.assertRaisesRegex(ValueError, r"bits must be an integer"):
                    load_spec(
                        bit_sets={"r": {"bits": width, "values": {"a": "0" * size}}}
                    )

    def test_subset_names_cannot_shadow_other_definitions(self):
        bit_set = {"bits": 1, "values": {"a": "0"}}
        composite = pattern_type(1, "0")
        atomic = {"call": "decode_imm_val(r)"}
        for bit_sets, operand_types in (
            ({"r": {**bit_set, "subsets": {"low": ["a"]}}, "r.low": bit_set}, {}),
            ({}, {"r": {**composite, "subsets": {"low": ["c0"]}}, "r.low": atomic}),
            ({"r.low": bit_set}, {"r": {**composite, "subsets": {"low": ["c0"]}}}),
            ({"r": {**bit_set, "subsets": {"low": ["a"]}}}, {"r.low": atomic}),
        ):
            with self.subTest(bit_sets=bit_sets, operand_types=operand_types):
                with self.assertRaisesRegex(ValueError, r"'r\.low'"):
                    load_spec(bit_sets=bit_sets, operand_types=operand_types)

    def test_unexpanded_domains_cannot_constrain_match_fields(self):
        wide = "000............."
        exact = "1000000000000000"
        subsets = {
            "wide_only": ["c0"],
            "exact": ["c1"],
            "with_wide": {"from": "exact", "include": ["wide_only"]},
            "without_wide": {"from": "exact", "exclude": ["wide_only"]},
        }
        bit_sets = {
            "domain": {
                "bits": 16,
                "values": {"c0": wide, "c1": exact},
                "subsets": subsets,
            }
        }
        tables = {
            "ids": {
                "kind": "array",
                "c_name": "ids",
                "value_type": "insn",
                "entries": ["M68K_INS_NOP"],
            }
        }
        for name in (
            "domain",
            "domain.wide_only",
            "domain.with_wide",
            "domain.without_wide",
        ):
            with self.subTest(name=name):
                lookup = rule(
                    "wide_constraint",
                    "x:16",
                    match={"constrain": {"x": name}},
                    insn={"table": "ids", "index": "x"},
                )
                with self.assertRaisesRegex(
                    ValueError, rf"unexpanded field domain '{name}'"
                ):
                    load_spec(lookup, bit_sets=bit_sets, tables=tables)

        operand_types = {
            "domain": {**pattern_type(16, wide, exact), "subsets": subsets}
        }
        for name in ("domain", "domain.wide_only"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(
                    ValueError, rf"unexpanded field domain '{name}'"
                ):
                    load_spec(
                        rule("wide_operand", "x:16", operands=[f"R:{name}(x)"]),
                        operand_types=operand_types,
                    )

        complete_match = rule(
            "narrow", "x:16", match={"constrain": {"x": "domain.exact"}}
        )
        complete_operand = rule("narrow", "x:16", operands=["R:domain.exact(x)"])
        for spec in (
            load_spec(complete_match, bit_sets=bit_sets),
            load_spec(complete_operand, operand_types=operand_types),
        ):
            _, set_name = spec.rules[0].constrain[0]
            self.assertEqual(spec.type_sets[set_name].values, frozenset({0x8000}))

    def test_bit_sets_validation_and_subsets(self):
        bit_sets = {
            "fmt": {
                "bits": 3,
                "values": {
                    "a": "000",
                    "b": "001",
                    "c": "010",
                    "d": "100",
                },
                "subsets": {
                    "ab": ["a", "b"],
                    "non_d": {"exclude": ["d"]},
                },
            }
        }
        spec = load_spec(
            rule(
                "r_fmt",
                match={
                    "units": ["0100111001110 f:3"],
                    "constrain": {"f": "fmt.non_d"},
                },
            ),
            bit_sets=bit_sets,
        )
        self.assertIn("fmt", spec.bit_sets)
        self.assertEqual(spec.type_sets["fmt.ab"].values, frozenset({0, 1}))
        self.assertEqual(spec.type_sets["fmt.non_d"].values, frozenset({0, 1, 2}))

        with self.assertRaisesRegex(ValueError, r"bit_set 'fmt' cannot be used"):
            load_spec(
                rule("bad_op", "0100111001110 f:3", operands=["R:fmt(f)"]),
                bit_sets=bit_sets,
            )

        with self.assertRaisesRegex(
            ValueError, r"cannot be defined in both bit_sets and operand_types"
        ):
            load_spec(
                bit_sets=bit_sets,
                operand_types={"fmt": {"call": "decode_imm_val(x)"}},
            )

        with self.assertRaisesRegex(ValueError, r"values 'x' and 'y' overlap"):
            load_spec(
                bit_sets={
                    "dup": {
                        "bits": 2,
                        "values": {"x": "0.", "y": ".1"},
                    }
                }
            )

        with self.assertRaisesRegex(ValueError, r"invalid size value"):
            load_spec(rule("bad_size", size={"call": "size_fn()"}))
