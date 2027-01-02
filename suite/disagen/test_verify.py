import unittest
from dataclasses import replace

from .test_support import load_spec, rule
from .tree import CHAIN_BIT, NODE_BIT, _TableBuilder, build_dispatch_tables
from .verify import build_and_verify

_ROOT = "10100101"
_FEATURE_BITS = {
    "A": "CS_MODE_M68K_020",
    "B": "CS_MODE_M68K_030",
    "C": "CS_MODE_M68K_040",
}


class VerifyTests(unittest.TestCase):
    def test_rejects_refinement_cycles(self):
        spec = load_spec(
            rule("first", _ROOT, refines="second"),
            rule("second", _ROOT, refines="first"),
            unit_bits=8,
        )
        with self.assertRaisesRegex(ValueError, r"root: refinement cycle:.*first"):
            build_and_verify(spec)

    def test_root_hard_tail_can_stop_chain_before_features(self):
        first = rule("first", _ROOT, "00000000", features={"any": ["A"]})
        second = rule("second", _ROOT, "00000001", features={"any": ["B"]})
        spec = load_spec(
            first,
            second,
            unit_bits=8,
            features={
                "bits": _FEATURE_BITS,
                "profiles": {"only_a": ["A"], "only_b": ["B"]},
            },
        )
        with self.assertRaisesRegex(ValueError, r"HARD TAIL CONFLICT.*first.*second"):
            build_and_verify(spec)

    def test_root_hard_tail_may_precede_a_stricter_rule_with_other_features(self):
        spec = load_spec(
            rule("first", _ROOT, "0000000.", features={"any": ["A"]}),
            rule("second", _ROOT, "00000001", features={"exclude": ["A"]}),
            unit_bits=8,
            features={"bits": _FEATURE_BITS},
        )
        verified = build_and_verify(spec)
        self.assertEqual(verified.slot_rules[int(_ROOT, 2)], spec.rules)

    def test_hard_tail_conflicts_exclude_earlier_active_matches(self):
        features = {
            "bits": _FEATURE_BITS,
            "profiles": {"base": [], "hard_only": ["A"], "both": ["A", "B"]},
        }
        for mode, before, after in (
            ("HARD", (), ()),
            ("HARD_FIRST", (), ("00000000",)),
            ("HARD_FIRST", ("00000000",), ()),
        ):
            for shadow in ("complete", "inactive", "shorter_stream", "partial"):
                with self.subTest(mode=mode, offset=len(before) + 1, shadow=shadow):
                    blocker_tail = (*before, "00000001", *after)
                    if shadow == "shorter_stream":
                        blocker_tail += ("........",)
                    spec = load_spec(
                        rule(
                            "a",
                            _ROOT,
                            *blocker_tail,
                            match={"tail_mode": "SOFT"},
                            features={"any": ["B"]} if shadow == "inactive" else {},
                            refines="c",
                        ),
                        rule(
                            "b",
                            _ROOT,
                            *before,
                            "00000000",
                            *after,
                            match={"tail_mode": mode},
                            features={"any": ["A"]},
                            refines="c",
                        ),
                        rule(
                            "c",
                            _ROOT,
                            *before,
                            "000000.." if shadow == "partial" else "0000000.",
                            *after,
                            match={"tail_mode": "SOFT"},
                        ),
                        unit_bits=8,
                        features=features,
                    )
                    if shadow == "complete":
                        verified = build_and_verify(spec)
                        self.assertEqual(
                            [r.rule_id for r in verified.slot_rules[int(_ROOT, 2)]],
                            ["a", "b", "c"],
                        )
                    else:
                        with self.assertRaisesRegex(
                            ValueError, r"HARD TAIL CONFLICT.*'b'.*'c'"
                        ):
                            build_and_verify(spec)

    def test_hard_first_later_tail_is_terminal_only_when_features_match(self):
        first = rule(
            "first",
            _ROOT,
            "00000000",
            "00000000",
            match={"tail_mode": "HARD_FIRST"},
            features={"any": ["A"]},
        )
        second = rule("second", _ROOT, "00000000", "00000001")
        kwargs = {"unit_bits": 8, "features": {"bits": _FEATURE_BITS}}
        with self.assertRaisesRegex(ValueError, r"HARD TAIL CONFLICT.*first.*second"):
            build_and_verify(load_spec(first, second, **kwargs))

        second["features"] = {"exclude": ["A"]}
        verified = build_and_verify(load_spec(first, second, **kwargs))
        self.assertEqual([u.match for u in verified.tail_pool], [0, 0, 0, 1])

    def test_hard_first_constraints_follow_their_last_dependency(self):
        bit_sets = {
            "zero": {"bits": 1, "values": {"zero": "0"}},
            "split_zero": {"bits": 2, "values": {"zero": "00"}},
        }
        for width in (8, 32):
            root = _ROOT.ljust(width, "0")
            for first_tail, later_tail, value_set, early in (
                ("00000000", "v:1 .......", "zero", False),
                ("v[1] 0000000", "v[0] .......", "split_zero", False),
                ("v:1 0000000", "........", "zero", True),
            ):
                with self.subTest(width=width, value_set=value_set, early=early):
                    a = rule(
                        "a",
                        root,
                        first_tail,
                        later_tail,
                        match={
                            "tail_mode": "HARD_FIRST",
                            "constrain": {"v": value_set},
                        },
                        features={"any": ["A"]},
                    )
                    b = rule(
                        "b",
                        root,
                        "10000000" if first_tail.startswith("v") else "00000000",
                        "1.......",
                        features={"exclude": ["A"]},
                    )
                    features = {
                        "bits": _FEATURE_BITS,
                        "profiles": {"without_a": [], "with_a": ["A"]},
                    }
                    spec = load_spec(
                        a, b, unit_bits=width, features=features, bit_sets=bit_sets
                    )
                    if early:
                        with self.assertRaisesRegex(
                            ValueError, r"HARD TAIL CONFLICT.*without_a.*'a'.*'b'"
                        ):
                            build_and_verify(spec)
                        continue
                    verified = build_and_verify(spec)
                    if value_set == "split_zero":
                        start, count = verified.tail_slice_by_rule["a"]
                        first, later = verified.tail_pool[start : start + count][-2:]
                        self.assertEqual((first.mask, later.mask), (0x7F, 0))

                    b["features"] = {"any": ["A"]}
                    with self.assertRaisesRegex(
                        ValueError, r"HARD TAIL CONFLICT.*with_a.*'a'.*'b'"
                    ):
                        build_and_verify(
                            load_spec(
                                a,
                                b,
                                unit_bits=width,
                                features=features,
                                bit_sets=bit_sets,
                            )
                        )

    def test_hard_first_split_root_constraint_is_checked_with_first_tail(self):
        bit_sets = {"same": {"bits": 2, "values": {"zero": "00", "ones": "11"}}}
        for width in (8, 32):
            prefix = "0" * (width - 1)
            a = rule(
                "a",
                f"{prefix} v[1]",
                "v[0] .......",
                "00000000",
                match={"tail_mode": "HARD_FIRST", "constrain": {"v": "same"}},
                features={"any": ["A"]},
            )
            b = rule(
                "b",
                prefix + "1",
                "0.......",
                features={"exclude": ["A"]},
            )
            # Put the first checked unit on a before b, even though b fixes
            # one more root bit.
            a["refines"] = "b"
            with self.subTest(width=width), self.assertRaisesRegex(
                ValueError, r"HARD TAIL CONFLICT.*'a'.*'b'"
            ):
                build_and_verify(
                    load_spec(
                        a,
                        b,
                        unit_bits=width,
                        bit_sets=bit_sets,
                        features={"bits": _FEATURE_BITS},
                    )
                )

    def test_soft_tail_overlap_uses_stream_bytes_and_endianness(self):
        split = rule(
            "split", _ROOT, "......0.", "00000001", match={"tail_mode": "SOFT"}
        )
        word = rule("word", _ROOT, "00000001.......0", match={"tail_mode": "SOFT"})
        verified = build_and_verify(load_spec(split, word, unit_bits=8, endian="big"))
        self.assertEqual([u.byte_offset for u in verified.tail_pool], [1, 2, 1])
        for endian in ("little", "bi"):
            with self.subTest(endian=endian), self.assertRaisesRegex(
                ValueError, r"CONFLICT.*split.*word"
            ):
                build_and_verify(load_spec(split, word, unit_bits=8, endian=endian))

    def test_missing_profiles_still_check_unconditional_and_feature_conflicts(self):
        for a_features, b_features in (({}, {}), ({"any": ["A"]}, {"any": ["B"]})):
            with self.subTest(a=a_features, b=b_features), self.assertRaisesRegex(
                ValueError, r"CONFLICT.*first.*second"
            ):
                build_and_verify(
                    load_spec(
                        rule("first", _ROOT, features=a_features),
                        rule("second", _ROOT, features=b_features),
                        unit_bits=8,
                        features={"bits": _FEATURE_BITS},
                    )
                )

    def test_late_constraint_disambiguates_overlapping_tails(self):
        bit_sets = {
            "bit": {
                "bits": 1,
                "values": {"zero": "0", "one": "1"},
                "subsets": {"zero": ["zero"], "one": ["one"]},
            }
        }
        first = rule(
            "first",
            _ROOT,
            "v:1 .......",
            match={"tail_mode": "SOFT", "constrain": {"v": "bit.zero"}},
        )
        second = rule(
            "second",
            _ROOT,
            "v:1 .......",
            match={"tail_mode": "SOFT", "constrain": {"v": "bit.one"}},
        )
        verified = build_and_verify(
            load_spec(first, second, bit_sets=bit_sets, unit_bits=8)
        )
        self.assertTrue(verified.root_refs[int(_ROOT, 2)] & CHAIN_BIT)
        self.assertEqual(len(verified.nodes), 0)
        self.assertEqual(
            [(u.mask, u.match) for u in verified.tail_pool],
            [(0x80, 0x00), (0x80, 0x80)],
        )

        second["match"]["constrain"]["v"] = "bit.zero"
        with self.assertRaisesRegex(ValueError, "CONFLICT"):
            build_and_verify(load_spec(first, second, bit_sets=bit_sets, unit_bits=8))

    def test_split_constraints_distinguish_slots_with_the_same_candidates(self):
        bit_sets = {"same": {"bits": 2, "values": {"zero": "00", "ones": "11"}}}
        a = rule(
            "a",
            "0000000 f[1]",
            "f[0] .......",
            match={"tail_mode": "SOFT", "constrain": {"f": "same"}},
        )
        b = rule("b", "00000001", "0.......", match={"tail_mode": "SOFT"})
        verified = build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))
        self.assertEqual([r.rule_id for r in verified.slot_rules[1]], ["b", "a"])

        # The candidate lists agree in slots 0 and 1, but a and b overlap
        # only in slot 1. A cache keyed solely by rule IDs would miss it.
        b = rule("b", "0000000.", "1.......", match={"tail_mode": "SOFT"})
        with self.assertRaisesRegex(ValueError, r"CONFLICT at 0x0001.*'a'.*'b'"):
            build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))

    def test_partially_fixed_tail_fields_can_prove_disjointness(self):
        bit_sets = {"low": {"bits": 2, "values": {"zero": "00", "one": "01"}}}
        a = rule(
            "a",
            _ROOT,
            "v:2 ......",
            match={"tail_mode": "SOFT", "constrain": {"v": "low"}},
        )
        b = rule("b", _ROOT, "1.......", match={"tail_mode": "SOFT"})
        build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))

        b = rule("b", _ROOT, ".0......", match={"tail_mode": "SOFT"})
        with self.assertRaisesRegex(ValueError, r"CONFLICT.*'a'.*'b'"):
            build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))

    def test_fields_with_different_widths_can_conflict_on_shared_bits(self):
        bit_sets = {
            "same": {"bits": 2, "values": {"zero": "00", "ones": "11"}},
            "other": {
                "bits": 3,
                "values": {"a": "010", "b": "101", "equal": "000"},
                "subsets": {"unequal": ["a", "b"]},
            },
        }
        a = rule(
            "a",
            _ROOT,
            "v:2 ......",
            match={"tail_mode": "SOFT", "constrain": {"v": "same"}},
        )
        b = rule(
            "b",
            _ROOT,
            "v:3 .....",
            match={"tail_mode": "SOFT", "constrain": {"v": "other.unequal"}},
        )
        build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))

        b = rule(
            "b",
            _ROOT,
            "v:3 .....",
            match={"tail_mode": "SOFT", "constrain": {"v": "other"}},
        )
        with self.assertRaisesRegex(ValueError, r"CONFLICT.*'a'.*'b'"):
            build_and_verify(load_spec(a, b, bit_sets=bit_sets, unit_bits=8))

    def test_dispatch_tree_synthesizes_switch_for_soft_run(self):
        rules = [
            rule("r0", _ROOT, "0000 ....", match={"tail_mode": "SOFT"}),
            rule("r1", _ROOT, "0001 ....", match={"tail_mode": "SOFT"}),
            rule("r2", _ROOT, "0010 ....", match={"tail_mode": "SOFT"}),
            rule("r3", _ROOT, "0011 ....", match={"tail_mode": "SOFT"}),
            rule("r4", _ROOT, "0100 ....", match={"tail_mode": "SOFT"}),
        ]
        verified = build_and_verify(load_spec(*rules, unit_bits=8))
        ref = verified.root_refs[int(_ROOT, 2)]
        self.assertTrue(ref & NODE_BIT)
        self.assertEqual(len(verified.nodes), 1)
        node = verified.nodes[0]
        self.assertEqual(
            (node.byte_offset, node.unit_bits, node.shift, node.mask), (1, 8, 4, 0x7)
        )
        self.assertEqual(len(verified.sub_refs), 8)

    def test_dispatch_tree_constraint_aware_and_hard_run_switching(self):
        bit_sets = {
            "grp": {
                "bits": 3,
                "values": {f"v{i}": f"{i:03b}" for i in range(6)},
                "subsets": {
                    "g0": ["v0"],
                    "g1": ["v1"],
                    "g2": ["v2"],
                    "g3": ["v3"],
                    "g4": ["v4", "v5"],
                },
            }
        }
        # Five rules differing solely via a 3-bit constrained field in bits [3:1].
        rules = [
            rule(
                f"c{i}",
                _ROOT,
                "0000 f:3 .",
                match={"tail_mode": "SOFT", "constrain": {"f": f"grp.g{i}"}},
            )
            for i in range(5)
        ]
        verified = build_and_verify(load_spec(*rules, bit_sets=bit_sets, unit_bits=8))
        self.assertEqual(len(verified.nodes), 1)
        node = verified.nodes[0]
        self.assertEqual((node.shift, node.mask), (1, 0x7))
        # Buckets 6 and 7 are excluded by grp constraints.
        self.assertEqual(verified.sub_refs[node.table_idx + 6], 0)
        self.assertEqual(verified.sub_refs[node.table_idx + 7], 0)

        # HARD run is switchable only when rest is empty.
        hard_spec = load_spec(
            *[
                rule(f"h{i}", _ROOT, f"{i:04b} ....", match={"tail_mode": "HARD"})
                for i in range(5)
            ],
            rule("fb", _ROOT, "........", fallback=True, match={"tail_mode": "SOFT"}),
            unit_bits=8,
        )
        hard_rules = hard_spec.rules[:5]
        fb_rule = hard_spec.rules[5]
        ids = {r.rule_id: i for i, r in enumerate(hard_spec.rules, start=1)}
        refs_only, _, nodes_only, _ = build_dispatch_tables([hard_rules], ids)
        self.assertTrue(refs_only[0] & NODE_BIT)
        self.assertEqual(len(nodes_only), 1)
        self.assertEqual(nodes_only[0].fallback_ref, 0)

        refs_with_fb, _, nodes_with_fb, _ = build_dispatch_tables(
            [[*hard_rules, fb_rule]], ids
        )
        self.assertTrue(refs_with_fb[0] & CHAIN_BIT)
        self.assertEqual(len(nodes_with_fb), 0)

    def test_verify_32bit_symbolic_conflicts_and_root_tree(self):
        base_rules = [
            rule(
                f"op{i}",
                f".000000000000000000000000 {i:03b} 0011",
            )
            for i in range(5)
        ]
        # Strict refinement of op0 (bit 31 fixed to 1).
        refined = rule("op0_hi", "1000000000000000000000000 000 0011")
        spec = load_spec(*base_rules, refined, unit_bits=32, endian="little")
        verified = build_and_verify(spec)
        self.assertTrue(verified.root_ref & NODE_BIT)
        self.assertGreaterEqual(len(verified.nodes), 1)
        self.assertEqual(verified.root_refs, [])
        self.assertLess(
            verified.rule_ids_ordered.index("op0_hi"),
            verified.rule_ids_ordered.index("op0"),
        )

        # Overlapping 32-bit patterns must conflict symbolically.
        dup_spec = load_spec(
            rule("a", "0000000000000000000000000 000 001."),
            rule("b", "0000000000000000000000000 000 00.1"),
            unit_bits=32,
            endian="little",
        )
        with self.assertRaisesRegex(ValueError, r"CONFLICT.*a.*b"):
            build_and_verify(dup_spec)

    def test_symbolic_intersection_must_be_fully_shadowed_by_refinements(self):
        a = rule("a", "1" + "." * 31)
        b = rule("b", ".1" + "." * 30)
        overlap = rule("overlap", "11" + "." * 30)
        left = rule("left", "110" + "." * 29)
        right = rule("right", "111" + "." * 29)
        long_overlap = rule(
            "long", "11" + "." * 30, "........", match={"tail_mode": "SOFT"}
        )
        for blockers in ((overlap,), (left, right)):
            with self.subTest(blockers=tuple(r["id"] for r in blockers)):
                verified = build_and_verify(
                    load_spec(a, b, *blockers, unit_bits=32, endian="bi")
                )
                self.assertEqual(verified.rule_ids_ordered[-2:], ["a", "b"])
        for blocker in (left, long_overlap):
            with self.subTest(blocker=blocker["id"]), self.assertRaisesRegex(
                ValueError, r"CONFLICT.*'a'.*'b'"
            ):
                build_and_verify(load_spec(a, b, blocker, unit_bits=32, endian="bi"))

        right["features"] = {"exclude": ["A"]}
        for profiles, name in (({}, "<unprofiled>"), ({"with_a": ["A"]}, "with_a")):
            with self.subTest(profile=name), self.assertRaisesRegex(
                ValueError, rf"CONFLICT.*'{name}'.*'a'.*'b'"
            ):
                build_and_verify(
                    load_spec(
                        a,
                        b,
                        left,
                        right,
                        features={"bits": _FEATURE_BITS, "profiles": profiles},
                        unit_bits=32,
                        endian="bi",
                    )
                )

    def test_auto_refines_using_bits_forced_by_constraint_values(self):
        bit_sets = {
            "one": {"bits": 2, "values": {"value": "10"}},
            "two": {"bits": 3, "values": {"low": "100", "high": "101"}},
        }
        for field, values in (("v:2 ......", "one"), ("v:3 .....", "two")):
            narrow = rule(
                "z_narrow",
                _ROOT,
                field,
                match={"tail_mode": "SOFT", "constrain": {"v": values}},
            )
            broad = rule("a_broad", _ROOT, "1.......", match={"tail_mode": "SOFT"})
            with self.subTest(values=values):
                verified = build_and_verify(
                    load_spec(narrow, broad, bit_sets=bit_sets, unit_bits=8)
                )
                self.assertEqual(verified.rule_ids_ordered, ["z_narrow", "a_broad"])

                equal = rule("equal", _ROOT, "10......", match={"tail_mode": "SOFT"})
                with self.assertRaisesRegex(ValueError, r"CONFLICT"):
                    build_and_verify(
                        load_spec(narrow, equal, bit_sets=bit_sets, unit_bits=8)
                    )

    def test_auto_refines_orders_strict_subset_before_broad_rule(self):
        bit_type = {
            "bit": {
                "bits": 1,
                "cases": {
                    "zero": {"pattern": "0", "call": "decode_imm_val(0)"},
                    "one": {"pattern": "1", "call": "decode_imm_val(1)"},
                },
                "subsets": {"zero": ["zero"]},
            }
        }
        broad = rule("aaa_broad", _ROOT, "0000....", match={"tail_mode": "SOFT"})
        narrow = rule("zzz_narrow", _ROOT, "00000001", match={"tail_mode": "SOFT"})
        verified = build_and_verify(load_spec(broad, narrow, unit_bits=8))
        self.assertEqual(
            [r.rule_id for r in verified.sorted_rules], ["zzz_narrow", "aaa_broad"]
        )

        # Equivalent bit-vs-constraint encodings must still conflict.
        eq_bit = rule("eq_bit", _ROOT, "0.......", match={"tail_mode": "SOFT"})
        eq_con = rule(
            "eq_con",
            _ROOT,
            "b:1 .......",
            match={"tail_mode": "SOFT", "constrain": {"b": "bit.zero"}},
        )
        with self.assertRaisesRegex(ValueError, "CONFLICT"):
            build_and_verify(
                load_spec(eq_bit, eq_con, operand_types=bit_type, unit_bits=8)
            )

    def test_sub_refs_can_use_the_last_16_bit_index(self):
        spec = load_spec(
            *[rule(f"r{i}", f"{i:03b}" + "." * 29) for i in range(6)],
            unit_bits=32,
        )
        ids = {r.rule_id: i for i, r in enumerate(spec.rules, start=1)}
        builder = _TableBuilder(ids, spec.type_sets, min_unit_idx=0)
        builder.sub_refs = [0] * (0x10000 - 8)

        ref = builder.build_switch_ref(spec.rules[:5], 0, {})
        self.assertEqual(ref, NODE_BIT | 1)
        self.assertEqual(builder.nodes[0].table_idx + builder.nodes[0].mask, 0xFFFF)
        self.assertEqual(builder.sub_refs[-8:], [1, 2, 3, 4, 5, 0, 0, 0])
        with self.assertRaisesRegex(ValueError, r"Sub-ref table offset"):
            builder.build_switch_ref(spec.rules[1:], 0, {})

    def test_reference_tag_cannot_overlap_a_descriptor_id_or_chain_offset(self):
        spec = load_spec(rule("single"), rule("fallback", "." * 16, fallback=True))
        single, fallback = spec.rules
        spec.rules = [
            replace(
                single, rule_id=str(op), units=(replace(single.units[0], match=op),)
            )
            for op in range(NODE_BIT)
        ]
        with self.assertRaisesRegex(ValueError, r"descriptor count .*14-bit"):
            build_and_verify(spec)
