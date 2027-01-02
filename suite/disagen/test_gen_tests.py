import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from collections import Counter, defaultdict
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from .gen_tests import Baseline, main
from .m68k_cases import M68KAdapter
from .space import Adapter, count_space, iter_vectors, predict, select
from .spec import load_arch_spec
from .test_support import ROOT, SPEC_DIR, load_spec, rule
from .verify import build_and_verify


def _tiny(*rules, **kwargs):
    kwargs.setdefault("features", {"bits": {}})
    return load_spec(*rules, unit_bits=8, **kwargs)


def _goals(vectors):
    modes = defaultdict(set)
    for vector in vectors:
        for insn in vector.prediction.insns:
            if insn.address == 0x1000:
                modes[insn.id].update((i, m) for i, m in enumerate(insn.modes) if m)
    return modes


class SpaceTests(unittest.TestCase):
    def test_exhaustive_two_byte_truth(self):
        spec = _tiny(
            rule(
                "special",
                "1010 ....",
                "10 i:2 ....",
                refines="base",
                match={"tail_mode": "SOFT", "constrain": {"i": "allowed"}},
                insn={"table": "ids", "index": "i"},
            ),
            rule("base", "1010 ...."),
            rule("reject", "11111111", action="UNDECODED"),
            tables={
                "ids": {
                    "kind": "array",
                    "c_name": "s_ids",
                    "value_type": "insn",
                    "entries": ["M68K_INS_ADD", "M68K_INS_ADD", "M68K_INS_SUB"],
                }
            },
            bit_sets={"allowed": {"bits": 2, "values": {"a": "0.", "b": "10"}}},
        )
        verified, adapter = build_and_verify(spec), Adapter(spec)
        selection = select(spec, coverage="full")
        profile = selection.profiles[0]
        wanted = set()
        for root in range(256):
            in_range = 0xA0 <= root <= 0xAF
            for tail in [None, *range(256)]:
                data = bytes([root]) if tail is None else bytes([root, tail])
                if in_range and tail is not None and 0x80 <= tail <= 0xAF:
                    idx = (tail >> 4) & 3
                    expected = (
                        "special",
                        "M68K_INS_SUB" if idx == 2 else "M68K_INS_ADD",
                        2,
                        idx,
                    )
                elif in_range:
                    expected = ("base", "M68K_INS_NOP", 1, None)
                else:
                    expected = None
                wanted.add((root, expected))
                result = predict(spec, verified, adapter, profile, data)
                actual = result.insns[0] if result.insns else None
                self.assertEqual(
                    (
                        (actual.rule_id, actual.id, actual.size, actual.selector_index)
                        if actual
                        else None
                    ),
                    expected,
                    data.hex(),
                )
                if root == 0xFF:
                    self.assertEqual(result.reason, "undecoded")
        vectors = list(iter_vectors(spec, verified, adapter, selection))
        got = set()
        for v in vectors:
            first = v.prediction.insns[0] if v.prediction.insns else None
            got.add(
                (
                    v.root,
                    (
                        (first.rule_id, first.id, first.size, first.selector_index)
                        if first
                        else None
                    ),
                )
            )
        self.assertEqual(got, wanted)
        self.assertEqual(len({v.data for v in vectors}), len(vectors))
        compact = list(iter_vectors(spec, verified, adapter, select(spec)))
        self.assertEqual(_goals(compact), _goals(vectors))
        self.assertEqual(len(compact), 3)
        self.assertLess(len({v.root for v in compact}), 256)

    def test_split_endian_and_constrained_tail(self):
        spec = _tiny(
            rule(
                "split",
                "0000000 i[1]",
                "01010101 ....... i[0]",
                match={"constrain": {"i": "allowed"}},
                insn={"enum_offset": "M68K_INS_ADD", "index": "i"},
            ),
            endian="bi",
            bit_sets={"allowed": {"bits": 2, "values": {"x": "00", "y": "11"}}},
        )
        selection = select(spec, roots=(0, 2), coverage="full")
        vectors = list(
            iter_vectors(spec, build_and_verify(spec), Adapter(spec), selection)
        )
        self.assertEqual(
            {
                (v.profile.endian, v.data.hex(), v.prediction.insns[0].id)
                for v in vectors
                if v.prediction.insns
            },
            {
                ("big", "005500", "M68K_INS_ADD"),
                ("big", "015501", "M68K_INS_ADDQ"),
                ("little", "000055", "M68K_INS_ADD"),
                ("little", "010155", "M68K_INS_ADDQ"),
            },
        )
        self.assertIn("constraint", {v.prediction.reason for v in vectors})

    def test_ext_and_shorter_winner(self):
        spec = _tiny(
            rule(
                "long",
                "00100100",
                "00000000",
                "11111111",
                refines="short",
                match={"tail_mode": "SOFT"},
            ),
            rule(
                "short",
                "00100100",
                ext=["....... idx:1"],
                insn={"enum_offset": "M68K_INS_ADD", "index": "idx"},
            ),
        )
        verified, adapter = build_and_verify(spec), Adapter(spec)
        selection = select(spec, roots=(0x24, 0x25), coverage="full")
        values = {
            v.data.hex(): v.prediction
            for v in iter_vectors(spec, verified, adapter, selection)
        }
        self.assertEqual(values["2400"].insns[0].id, "M68K_INS_ADD")
        self.assertEqual(values["2401"].insns[0].id, "M68K_INS_ADDA")
        self.assertEqual(values["2400ff"].insns[0].rule_id, "long")
        self.assertEqual(values["24"].reason, "short-ext")
        stream = predict(
            spec,
            verified,
            adapter,
            selection.profiles[0],
            bytes.fromhex("2400240100"),
            100,
        )
        self.assertEqual(
            [(i.address, i.size) for i in stream.insns], [(100, 2), (102, 2)]
        )
        self.assertEqual(stream.reason, "unmatched")

    def test_features_and_hard_abort_order(self):
        features = {
            "bits": {"A": "MODE_A", "B": "MODE_B", "X": "MODE_X"},
            "groups": {"AB": ["A", "B"]},
            "implies": {"B": ["A"]},
            "profiles": {
                "b": ["B"],
                "ab": ["AB"],
                "alias": ["A", "B"],
                "excluded": ["B", "X"],
            },
        }
        guards = {"any": ["A"], "exclude": ["X"]}
        spec = _tiny(
            rule("hard", "00000001", "11111111", features=guards),
            rule(
                "first",
                "00000010",
                "11111111",
                "00000000",
                match={"tail_mode": "HARD_FIRST"},
                features=guards,
            ),
            features=features,
        )
        verified, adapter = build_and_verify(spec), Adapter(spec)
        profiles = {p.name: p for p in select(spec).profiles}
        self.assertEqual(profiles["ab"].names, ("ab", "alias"))
        self.assertEqual(profiles["b"].bits, ("MODE_B",))
        self.assertEqual(profiles["b"].features, profiles["ab"].features)
        for name, data, stop in (
            ("excluded", "01", "short-tail"),
            ("excluded", "0101", "tail"),
            ("excluded", "01ff", "feature"),
            ("excluded", "0200", "tail"),
            ("excluded", "02ff", "feature"),
            ("b", "02ff", "short-tail"),
            ("b", "02ffff", "tail"),
            ("b", "02ff00", None),
        ):
            self.assertEqual(
                predict(
                    spec, verified, adapter, profiles[name], bytes.fromhex(data)
                ).reason,
                stop,
            )

    def test_bounded_32_bit_roots(self):
        spec = load_spec(
            rule(
                "wide",
                "1 ............................. i:2",
                match={"constrain": {"i": "odd"}},
            ),
            unit_bits=32,
            endian="little",
            features={"bits": {}},
            bit_sets={"odd": {"bits": 2, "values": {"x": ".1"}}},
        )
        with self.assertRaisesRegex(ValueError, "explicit"):
            select(spec)
        selection = select(spec, roots=(0x80000000, 0x80000004), coverage="full")
        vectors = iter_vectors(spec, build_and_verify(spec), Adapter(spec), selection)
        self.assertEqual(
            [v.data.hex() for v in vectors if v.prediction.insns],
            ["01000080", "03000080"],
        )

    def test_scope_and_blockers(self):
        spec = _tiny(
            rule("winner", "00000000", refines="covered"),
            rule("covered", "00000000"),
            rule("outside", "00000001"),
            rule("disabled", "00000000", features={"any": ["X"]}),
            features={"bits": {"X": "MODE_X"}, "profiles": {"plain": []}},
        )
        result = count_space(
            spec, build_and_verify(spec), Adapter(spec), select(spec, roots=(0, 1))
        )
        self.assertEqual(
            result["plain"]["unreachable"],
            {
                "covered": {"reason": "shadowed", "by": ["winner"]},
                "disabled": {"reason": "feature"},
            },
        )

    def test_blockers_intersect_the_selected_domain(self):
        soft = {"tail_mode": "SOFT"}
        spec = _tiny(
            rule("winner", "00000000", "00000000", match=soft, refines="covered"),
            rule("another", "00000000", "11111111", match=soft),
            rule("covered", "00000000", "00000000", match=soft),
            rule(
                "impossible",
                "000000 i[1] 0",
                "01..... i[0]",
                match={**soft, "constrain": {"i": "upper"}},
            ),
            rule("exclusive", "00000001", refines="pruned", exclusive=True),
            rule("pruned", "00000001"),
            bit_sets={"upper": {"bits": 2, "values": {"x": "1."}}},
        )
        verified, adapter = build_and_verify(spec), Adapter(spec)
        for mode in ("compact", "full"):
            selection = select(spec, roots=(0, 2), coverage=mode)
            report = count_space(spec, verified, adapter, selection)["default"]
            self.assertEqual(
                report["unreachable"],
                {
                    "covered": {"reason": "shadowed", "by": ["winner"]},
                    "impossible": {"reason": "unsatisfiable"},
                    "pruned": {"reason": "shadowed", "by": ["exclusive"]},
                },
            )

    def test_refuse_unknown_semantics(self):
        unknown = _tiny(
            rule("unknown", "00000000", operands=["R:a"]),
            operand_types={"a": {"call": "other()"}},
        )
        with self.assertRaisesRegex(ValueError, "other"):
            M68KAdapter(unknown)
        with self.assertRaisesRegex(ValueError, "unexpanded"):
            _tiny(
                rule("wide", "00000000", "x:16", match={"constrain": {"x": "domain"}}),
                bit_sets={
                    "domain": {
                        "bits": 16,
                        "values": {
                            "wide": "0...............",
                            "small": "1000000000000000",
                        },
                    }
                },
            )
        with self.assertRaisesRegex(ValueError, "profiles"):
            select(_tiny(rule("x", "00000000"), features={"bits": {"A": "MODE_A"}}))

    def test_global_cover_keeps_locally_redundant_candidates(self):
        spec = _tiny(
            *[
                rule(
                    pair,
                    f"{i:08b}",
                    features={"any": ["A" if i < 3 else "B"]},
                    operands=[f"R:{pair[0]}(0)", f"W:{pair[1]}(0)"],
                )
                for i, pair in enumerate(("dd", "da", "ad", "ai", "ia"))
            ],
            rule("ret_a", "00000101", features={"any": ["A"]}, insn="M68K_INS_RTS"),
            rule("ret_b", "00000110", features={"any": ["B"]}, insn="M68K_INS_RTS"),
            operand_types={
                "d": {"call": "decode_dreg(n)"},
                "a": {"call": "decode_areg(n)"},
                "i": {"call": "decode_imm_val(n)"},
            },
            features={
                "bits": {"A": "MODE_A", "B": "MODE_B"},
                "profiles": {"a": ["A"], "b": ["B"]},
            },
        )
        verified, adapter = build_and_verify(spec), M68KAdapter(spec)
        separate = list(
            iter_vectors(spec, verified, adapter, select(spec, per_profile=True))
        )
        self.assertNotIn(0, {v.root for v in separate})
        chosen = list(iter_vectors(spec, verified, adapter, select(spec)))
        self.assertEqual(_goals(chosen), _goals(separate))
        self.assertEqual({v.root for v in chosen if v.root < 5}, {0, 3, 4})
        self.assertEqual(sum(v.root in (5, 6) for v in chosen), 1)

    def test_compact_is_irredundant(self):
        ops = {"d": {"call": "decode_dreg(n)"}, "a": {"call": "decode_areg(n)"}}
        spec = _tiny(
            *[
                rule(name, f"{i:08b}", operands=[f"R:{src}(0)", f"W:{dst}(0)"])
                for i, (name, src, dst) in enumerate(
                    (("dd", "d", "d"), ("da", "d", "a"), ("ad", "a", "d"))
                )
            ],
            operand_types=ops,
        )
        verified, adapter = build_and_verify(spec), M68KAdapter(spec)
        compact = list(iter_vectors(spec, verified, adapter, select(spec)))
        self.assertEqual([v.root for v in compact], [1, 2])
        self.assertEqual(len(_goals(compact)["M68K_INS_NOP"]), 4)


class M68KSpaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_arch_spec(SPEC_DIR / "arch.json", ROOT)
        cls.verified = build_and_verify(cls.spec)
        cls.adapter = M68KAdapter(cls.spec)
        cls.profiles = {name: p for p in select(cls.spec).profiles for name in p.names}

    def decode(self, data, profile="m68k20"):
        return predict(
            self.spec,
            self.verified,
            self.adapter,
            self.profiles[profile],
            bytes.fromhex(data),
        )

    def cases(
        self,
        start,
        end=None,
        profiles=("m68k20",),
        mode="full",
        streams=False,
        *,
        per_profile=False,
        same_result=False,
    ):
        selection = select(
            self.spec,
            profiles,
            (start, end or start + 1),
            mode,
            streams,
            per_profile=per_profile,
            same_result=same_result,
        )
        reports = {}
        vectors = list(
            iter_vectors(
                self.spec, self.verified, self.adapter, selection, reports=reports
            )
        )
        self.assertEqual(
            reports, count_space(self.spec, self.verified, self.adapter, selection)
        )
        return vectors, reports

    def test_profiles_and_representative_instructions(self):
        self.assertEqual(len(self.profiles), 14)
        self.assertEqual(len(set(self.profiles.values())), 13)
        for profile, data, ident, size in (
            ("m68k", "66ff", "BNE", 2),
            ("m68k10", "66ff", "BNE", 2),
            ("m68k20", "66ff00000002", "BNE", 6),
            ("m68k", "4afc", "ILLEGAL", 2),
            ("m68k20", "4c421000", "DIVUL", 4),
            ("m68k20", "4c421803", "DIVSL", 4),
            ("m68k20", "4c421001", "DIVU", 4),
            ("m68k", "48e70001", "MOVEM", 4),
            ("m68k", "23fc1122334455667788", "MOVE", 10),
            ("m68k20", "f2000018", "FABS", 4),
            ("m68kcpu32", "f80001c02000", "LPSTOP", 6),
            ("m68kcfv4", "00c0", "BITREV", 2),
        ):
            with self.subTest(profile=profile, data=data):
                (insn,) = self.decode(data, profile).insns
                self.assertEqual((insn.id, insn.size), ("M68K_INS_" + ident, size))
        self.assertEqual(self.decode("66ff").reason, "short-operand")
        self.assertEqual(self.decode("66ff00000002", "m68kcfv2").reason, "undecoded")
        self.assertEqual(self.decode("f2000018").insns[0].operand_count, 1)
        self.assertEqual(self.decode("f2000418").insns[0].operand_count, 2)
        self.assertEqual(self.decode("4e7a0fff").reason, "control-register")
        self.assertEqual(self.decode("4e7a0801").insns[0].id, "M68K_INS_MOVEC")
        self.assertIn(
            bytes.fromhex("48e70001"), {v.data for v in self.cases(0x48E7)[0]}
        )

    def test_fpu_formats_and_conditions(self):
        for fmt, width in enumerate((4, 4, 12, 12, 2, 8, 2)):
            data = f"f23c{0x4000 | fmt << 10:04x}" + "00" * width
            self.assertEqual(self.decode(data).insns[0].size, 4 + width)
            self.assertEqual(self.decode(data[:-2]).reason, "short-operand")
            if fmt in (2, 3):
                self.assertFalse(self.decode(data, "m68kcfv4e").insns)
        vectors, _ = self.cases(0xF250)
        self.assertEqual(
            {
                v.prediction.insns[0].selector_index
                for v in vectors
                if v.prediction.insns
            },
            set(range(32)),
        )
        self.assertFalse(self.decode("f2004800").insns)
        self.assertFalse(self.decode("f2084000").insns)
        self.assertFalse(self.decode("f2008000").insns)

    def test_fc_and_lookahead_displacement(self):
        for suffix, form in (
            ("00", "sfc"),
            ("01", "dfc"),
            ("08", "dreg"),
            ("10", "imm"),
        ):
            (insn,) = self.decode("f01020" + suffix, "m68k30").insns
            self.assertEqual(insn.forms[0], "pmmu_fc:" + form)
        self.assertFalse(self.decode("f0102002", "m68k30").insns)
        for root, expected in (
            (0xF280, {"fpu_fbcc_16", "fpu_fnop"}),
            (0x8140, {"pack_rr_zero", "pack_rr_adj"}),
        ):
            vectors, _ = self.cases(root)
            self.assertEqual(
                {v.prediction.insns[0].rule_id for v in vectors if v.prediction.insns},
                expected,
            )

    def test_index_reads_and_sentinels(self):
        vectors, report = self.cases(0x21B0, streams=True)
        longest = bytes.fromhex("21b0" + "0133" + "00" * 8 + "0133" + "00" * 8)
        data = {v.data for v in vectors}
        self.assertTrue(all(longest[:i] in data for i in range(1, len(longest) + 1)))
        self.assertNotIn(b"", data)
        self.assertTrue(
            {
                "index-reserved-bit",
                "index-reserved-bd",
                "index-reserved-iis",
                "index-suppressed-post",
            }
            <= set(report["m68k20"]["negatives"])
        )
        framed = next(
            v
            for v in vectors
            if v.data == bytes.fromhex("4e71") + longest + bytes.fromhex("4e714e75")
        )
        self.assertEqual(
            [(i.id, i.address, i.size) for i in framed.prediction.insns],
            [
                ("M68K_INS_NOP", 0xFFE, 2),
                ("M68K_INS_MOVE", 0x1000, 22),
                ("M68K_INS_NOP", 0x1016, 2),
                ("M68K_INS_RTS", 0x1018, 2),
            ],
        )

    def test_compact_position_goals_and_aliases(self):
        compact, reports = self.cases(0x21B0, 0x21B8, mode="compact")
        goals = _goals(compact)["M68K_INS_MOVE"]
        self.assertEqual(len(compact), 4)
        self.assertEqual(
            goals,
            {
                (i, "M68K_AM_" + am)
                for i in (0, 1)
                for am in (
                    "AREGI_INDEX_8_BIT_DISP",
                    "AREGI_INDEX_BASE_DISP",
                    "MEMI_PRE_INDEX",
                    "MEMI_POST_INDEX",
                )
            },
        )
        self.assertEqual(reports["m68k20"]["covered"], 8)
        self.assertEqual(reports["m68k20"]["coverage"], 1)
        profiles = ("m68k", "m68k20", "m68kcfv2", "m68kcfv3")
        compact, reports = self.cases(
            0x6600, 0x6700, profiles, "compact", same_result=True
        )
        (branch,) = compact
        self.assertEqual(branch.prediction.insns[0].id, "M68K_INS_BNE")
        self.assertEqual(reports["m68kcfv2"]["aliases"], ["m68kcfv2", "m68kcfv3"])
        separate, _ = self.cases(0x6600, 0x6700, profiles, "compact", per_profile=True)
        self.assertEqual(
            Counter(v.profile.name for v in separate),
            {"m68k": 1, "m68k20": 1, "m68kcfv2": 1},
        )
        self.assertEqual([branch._replace(shared=()), *branch.shared], separate)
        for name, report in reports.items():
            direct = int(name == branch.profile.name)
            self.assertEqual(report["testcases"], direct)
            self.assertEqual(report["shared_testcases"], 1 - direct)
            self.assertEqual(report["direct_covered"], direct)
            self.assertEqual(report["covered"], 1)
        for root in (0x4C42, 0x4E7A, 0xF200, 0xF010, 0xA010):
            names = ("m68kcf",) if root == 0xA010 else ("m68k30",)
            full, _ = self.cases(root, profiles=names)
            compact, _ = self.cases(root, profiles=names, mode="compact")
            self.assertEqual(_goals(compact), _goals(full))
            self.assertTrue(
                all(
                    len(v.prediction.insns) == 1 and not v.prediction.reason
                    for v in compact
                )
            )

    def test_compact_cross_cpu_results(self):
        profiles = ("m68k20", "m68kcf")
        vectors, _ = self.cases(0x4C40, profiles=profiles, mode="compact")
        self.assertEqual(
            {v.prediction.insns[0].id for v in vectors if v.data.hex() == "4c401000"},
            {"M68K_INS_DIVUL", "M68K_INS_REMU"},
        )
        framed, _ = self.cases(
            0xF200, profiles=profiles, mode="compact", streams=True, same_result=True
        )
        (move,) = [v for v in framed if v.data.hex() == "4e71f20060004e714e75"]
        (peer,) = move.shared
        self.assertNotEqual(
            move.prediction.insns[1].rule_id, peer.prediction.insns[1].rule_id
        )
        self.assertEqual(move.prediction.insns[1].id, "M68K_INS_FMOVE")
        full, _ = self.cases(0x4E71, profiles=profiles)
        self.assertEqual(
            {v.profile.name for v in full if v.data.hex() == "4e71"}, set(profiles)
        )

    def test_compact_instruction_modes_across_encodings(self):
        profiles = ("m68k", "m68k20")
        exact, _ = self.cases(0x4100, 0x4181, profiles, "compact", same_result=True)
        self.assertEqual(
            {
                v.data.hex()
                for v in exact
                if v.prediction.insns[0].id == "M68K_INS_CHK"
                and v.prediction.insns[0].modes[0] == "M68K_AM_REG_DIRECT_DATA"
            },
            {"4100", "4180"},
        )
        compact, reports = self.cases(0x4100, 0x4181, profiles, "compact")
        self.assertEqual(_goals(compact), _goals(exact))
        self.assertEqual(
            sum(
                v.prediction.insns[0].id == "M68K_INS_CHK"
                and v.prediction.insns[0].modes[0] == "M68K_AM_REG_DIRECT_DATA"
                for v in compact
            ),
            1,
        )
        self.assertTrue(all(not v.shared for v in compact))
        self.assertEqual(sum(r["testcases"] for r in reports.values()), len(compact))
        for name, report in reports.items():
            direct = _goals(v for v in compact if v.profile.name == name)
            self.assertEqual(
                report["covered"], sum(len(m) or 1 for m in direct.values())
            )
        framed, _ = self.cases(0x4100, 0x4181, profiles, "compact", streams=True)
        self.assertEqual([v.data[2:-4] for v in framed], [v.data for v in compact])

    def test_same_id_and_mode_but_different_accumulators(self):
        spec = replace(self.spec, profiles={"mac": ["CF_MAC"], "emac": ["CF_EMAC"]})
        selection = select(spec, roots=(0xA180, 0xA181))
        adapter = M68KAdapter(spec)
        verified = build_and_verify(spec)
        (move,) = iter_vectors(spec, verified, adapter, selection)
        self.assertEqual(move.prediction.insns[0].id, "M68K_INS_MOVE")
        self.assertFalse(move.shared)
        exact = select(spec, roots=(0xA180, 0xA181), same_result=True)
        vectors = list(iter_vectors(spec, verified, adapter, exact))
        self.assertEqual({v.profile.name for v in vectors}, {"mac", "emac"})
        for v in vectors:
            self.assertEqual(v.data.hex(), "a180")
            self.assertEqual(v.prediction.insns[0].id, "M68K_INS_MOVE")
        if os.getenv("DISAGEN_BASELINE"):
            baseline = Baseline(
                ROOT, Path(os.environ["DISAGEN_BASELINE"]), spec, adapter
            )
            self.assertEqual(
                {
                    v.profile.name: baseline.expected(v)[0]["details"]["regs_read"][0]
                    for v in vectors
                },
                {"mac": "acc", "emac": "acc0"},
            )

    @unittest.skipUnless(
        os.getenv("DISAGEN_BASELINE"), "requires a frozen Capstone library"
    )
    def test_renamed_baseline(self):
        with TemporaryDirectory() as tmp:
            library = Path(os.environ["DISAGEN_BASELINE"])
            renamed = Path(tmp) / ("frozen-" + library.name)
            shutil.copyfile(library, renamed)
            output = Path(tmp) / "corpus"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "suite.disagen.gen_tests",
                    "--spec",
                    str(SPEC_DIR / "arch.json"),
                    "--profile",
                    "m68k",
                    "--roots",
                    "0x4e71:0x4e72",
                    "--baseline",
                    str(renamed),
                    "--out",
                    str(output),
                ],
                cwd=ROOT,
                check=True,
            )
            manifest = json.loads(
                (output / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["testcases"], 1)

    @unittest.skipUnless(
        os.getenv("DISAGEN_BASELINE"), "requires a frozen Capstone library"
    )
    def test_real_baseline_and_conflicting_spec(self):
        path = Path(os.environ["DISAGEN_BASELINE"])
        baseline = Baseline(ROOT, path, self.spec, self.adapter)
        movem = next(v for v in self.cases(0x48E7)[0] if v.data.hex() == "48e70001")
        (insn,) = baseline.expected(movem)
        mask, dest = insn["details"]["m68k"]["operands"]
        self.assertEqual(mask["register_bits"], 0x8000)
        self.assertNotIn("address_mode", mask)
        self.assertEqual(dest["mem"], {"base_reg": "a7"})
        indexed = next(
            v for v in self.cases(0x41F0)[0] if v.data.hex() == "41f0012600000000"
        )
        (lea,) = baseline.expected(indexed)
        mem = lea["details"]["m68k"]["operands"][0]["mem"]
        self.assertEqual(
            (mem["index_size"], mem["in_disp_size"], mem["out_disp_size"]),
            (-1, -1, -1),
        )
        ori = next(v for v in self.cases(0x0010)[0] if v.data.hex() == "00100000")
        (insn,) = baseline.expected(ori)
        self.assertEqual(insn["details"]["m68k"]["operands"][0]["imm"], 0)
        with TemporaryDirectory() as tmp:
            copy = Path(tmp) / "spec"
            shutil.copytree(SPEC_DIR, copy)
            source = copy / "isa_68000.json"
            content = json.loads(source.read_text(encoding="utf-8"))
            nop = next(r for r in content["instructions"] if r["id"] == "nop")
            nop["insn"] = "M68K_INS_RTS"
            source.write_text(json.dumps(content), encoding="utf-8")
            output = Path(tmp) / "out"
            error = io.StringIO()
            with redirect_stderr(error):
                status = main(
                    [
                        "--spec",
                        str(copy / "arch.json"),
                        "--profile",
                        "m68k",
                        "--roots",
                        "0x4e71:0x4e72",
                        "--out",
                        str(output),
                        "--baseline",
                        str(path),
                    ]
                )
            self.assertNotEqual(status, 0)
            self.assertIn("baseline conflict", error.getvalue())
            self.assertFalse(output.exists())
