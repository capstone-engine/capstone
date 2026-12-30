"""Generate replayable cstest inputs from a disagen specification."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import sys
from contextlib import contextmanager
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from .__main__ import _check_or_write, add_spec_arguments
from .m68k_cases import M68KAdapter
from .space import Adapter, Vector, count_space, instruction_ids, iter_vectors, select
from .spec import ArchSpec, load_arch_spec
from .verify import build_and_verify


def _id_map(spec: ArchSpec) -> str:
    return "".join(
        f'\t{{ .str = "{symbol}", .val = {symbol} }},\n'
        for symbol in sorted(instruction_ids(spec))
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_bindings(root: Path, library: Path):
    bindings = root / "bindings/python"
    module = bindings / "capstone/__init__.py"
    if not module.is_file():
        raise ValueError(f"missing repository bindings: {module}")
    path = library.resolve(strict=True)
    if not path.is_file():
        raise ValueError(f"expected a baseline library file: {library}")
    old = os.environ.get("LIBCAPSTONE_PATH")
    os.environ["LIBCAPSTONE_PATH"] = str(library.absolute().parent)
    sys.path.insert(0, str(bindings))
    try:
        cs = importlib.import_module("capstone")
    finally:
        sys.path.pop(0)
        if old is None:
            del os.environ["LIBCAPSTONE_PATH"]
        else:
            os.environ["LIBCAPSTONE_PATH"] = old
    if not cs.__file__ or Path(cs.__file__).resolve() != module.resolve():
        raise ValueError(f"wrong Python bindings: {cs.__file__}")
    loaded = Path(cs._cs._name).resolve()
    if loaded != path:
        raise ValueError(f"baseline path mismatch: requested {path}, loaded {loaded}")
    if cs.cs_version() != cs.version_bind() or cs.cs_support(cs.CS_SUPPORT_DIET):
        raise ValueError("baseline version mismatch or diet build")
    return cs


class Baseline:
    def __init__(self, root, path, spec, adapter):
        self.metadata = {"sha256": _sha256(path)}
        self.cs = _load_bindings(root, path)
        self.metadata.update(
            binding_version=self.cs.version_bind(), library_version=self.cs.cs_version()
        )
        self.adapter = adapter
        self.arch = spec.target["prefix"]
        self.arch_id = getattr(self.cs, "CS_ARCH_" + self.arch)
        if not self.cs.cs_support(self.arch_id):
            raise ValueError(f"baseline lacks {self.arch} support")
        self.constants = importlib.import_module(f"capstone.{self.arch.lower()}_const")
        for value, symbol in enumerate(spec.enums["insn"]):
            if getattr(self.constants, symbol, None) != value:
                raise ValueError(f"incompatible binding instruction enum: {symbol}")
        self.handles = {}

    def _handle(self, profile):
        if profile not in self.handles:
            bits = 0
            for option in profile.options:
                if option.startswith("CS_MODE_"):
                    bits |= getattr(self.cs, option)
            handle = self.cs.Cs(self.arch_id, bits)
            handle.detail = True
            if not handle.detail:
                raise ValueError("baseline does not support detail")
            self.handles[profile] = handle
        return self.handles[profile]

    def expected(self, vector: Vector) -> list[dict[str, Any]]:
        predicted = vector.prediction.insns
        handle = self._handle(vector.profile)
        actual = list(handle.disasm(vector.data, vector.address))
        want = [
            (
                i.address,
                getattr(self.constants, i.id),
                i.size,
                tuple(getattr(self.constants, g) for g in i.groups),
                i.operand_count,
                tuple(getattr(self.constants, mode) if mode else 0 for mode in i.modes),
            )
            for i in predicted
        ]
        got = [
            (
                i.address,
                i.id,
                i.size,
                tuple(i.groups),
                len(i.operands),
                tuple(op.address_mode for op in i.operands),
            )
            for i in actual
        ]
        if want != got:
            raise ValueError(
                f"baseline conflict: {vector.profile.name} {vector.labels} "
                f"{vector.data.hex()} at {vector.address:#x}: expected "
                f"{vector.prediction} {want}, actual {got}"
            )
        return [self._instruction(i, p) for i, p in zip(actual, predicted)]

    def _instruction(self, insn, predicted) -> dict[str, Any]:
        details = {self.arch.lower(): self.adapter.details(insn)}
        if insn.groups:
            details["groups"] = [insn.group_name(g) for g in insn.groups]
        read, write = insn.regs_access()
        for key, regs in (
            ("regs_read", read),
            ("regs_write", write),
            ("regs_impl_read", insn.regs_read),
            ("regs_impl_write", insn.regs_write),
        ):
            if regs:
                details[key] = [insn.reg_name(reg) for reg in regs]
        return {
            "asm_text": f"{insn.mnemonic} {insn.op_str}".rstrip(),
            "id": predicted.id,
            "size": predicted.size,
            "details": details,
        }

    def case(self, vector: Vector, number: int) -> bytes:
        result = vector.prediction
        rule = next(
            (i.rule_id for i in result.insns if i.address == 0x1000), result.reason
        )
        name = f"{vector.profile.name}:{rule}:{vector.root:04x}:{number}"
        data = ", ".join(f"0x{byte:02x}" for byte in vector.data)
        expected = json.dumps(self.expected(vector), allow_nan=False)
        for peer in vector.shared:
            other = json.dumps(self.expected(peer), allow_nan=False)
            if other != expected:
                raise ValueError(
                    f"baseline conflict: {vector.profile.name} {vector.labels} and "
                    f"{peer.profile.name} {peer.labels} disagree for "
                    f"{vector.data.hex()} at {vector.address:#x}: {expected} != {other}"
                )
        return (
            f"  - input:\n      name: {json.dumps(name)}\n"
            f"      arch: {json.dumps(self.arch.lower())}\n"
            f"      bytes: [{data}]\n      address: {vector.address:#x}\n"
            f"      options: {json.dumps(vector.profile.options)}\n"
            f"    expected:\n      insns: {expected}\n"
        ).encode("utf-8")


def _input_hashes(spec_path, root):
    raw = json.loads(spec_path.read_text(encoding="utf-8"))
    return {
        "spec": _sha256(spec_path),
        "includes": {
            name: _sha256(spec_path.parent / name) for name in raw["includes"]
        },
        "header": _sha256(root / raw["header"]),
    }


def _summary(selection, reports, shard_size):
    logical = {}
    counts = (
        "roots_analyzed",
        "roots_written",
        "testcases",
        "targets",
        "covered",
        "candidates",
        "unique",
    )
    if selection.cross_profile and selection.same_result:
        counts += ("shared_testcases", "direct_covered")
    totals = {k: sum(r[k] for r in reports.values()) for k in counts}
    shards = 0
    for name, report in reports.items():
        n = (report["testcases"] + shard_size - 1) // shard_size
        shards += n
        for alias in report["aliases"]:
            logical[alias] = {
                "physical_profile": name,
                **{key: report[key] for key in counts},
                "coverage": report["coverage"],
                "shards": n,
            }
            if selection.cross_profile and selection.same_result:
                logical[alias]["direct_coverage"] = report["direct_coverage"]
    if selection.global_cover:
        totals["profile_targets"] = totals["targets"]
        totals["profile_covered"] = totals["covered"]
        totals["targets"] = sum(r["first_reachable_targets"] for r in reports.values())
        totals["covered"] = sum(r["first_written_targets"] for r in reports.values())
    result: dict[str, Any] = {
        "selection": {
            "coverage": selection.coverage,
            "roots": [selection.roots.start, selection.roots.stop],
            "profiles": sorted(logical),
            "streams": selection.streams,
            "shard_size": shard_size,
        },
        **totals,
        "target_unit": (
            "id-operand-position-address-mode"
            if selection.coverage == "compact"
            else "root-encoding-structure"
        ),
        "coverage": totals["covered"] / totals["targets"],
        "logical_roots": len(logical) * len(selection.roots),
        "shard_count": shards,
        "profiles": logical,
        "modes": reports,
        "unproduced_ids": sorted(
            set.intersection(*(set(r["unproduced_ids"]) for r in reports.values()))
        ),
    }
    if selection.cross_profile:
        result["selection"]["cross_profile_dedup"] = True
        if selection.global_cover:
            result["selection"]["dedup_key"] = result["target_unit"]
            result["profile_coverage"] = (
                totals["profile_covered"] / totals["profile_targets"]
            )
        else:
            result["direct_coverage"] = totals["direct_covered"] / totals["targets"]
    return result


class _Output:
    def __init__(self, directory, check, budget):
        self.directory = directory
        self.check = check
        self.remaining = budget
        self.shards = []

    @contextmanager
    def file(self, name):
        path = self.directory / name
        if not self.check:
            path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("rb" if self.check else "xb") as f:

            def emit(data):
                self.remaining -= len(data)
                if self.remaining < 0:
                    raise ValueError("corpus exceeds --max-bytes")
                if self.check:
                    if f.read(len(data)) != data:
                        raise ValueError(f"out of date: {name}")
                else:
                    f.write(data)

            yield emit
            if self.check and f.read(1):
                raise ValueError(f"extra data: {name}")

    def write(self, vectors, baseline, shard_size):
        for name, group in groupby(vectors, key=lambda v: v.profile.name):
            for seq, first in enumerate(group):
                filename = f"{name}/{seq:06d}.yaml"
                digest = hashlib.sha256()
                length = 0
                with self.file(filename) as emit:
                    header = b"test_cases:\n"
                    emit(header)
                    digest.update(header)
                    length += len(header)
                    vector = first
                    count = 0
                    while vector is not None:
                        data = baseline.case(vector, count)
                        digest.update(data)
                        length += len(data)
                        emit(data)
                        count += 1
                        if count == shard_size:
                            break
                        vector = next(group, None)
                self.shards.append(
                    {
                        "path": filename,
                        "testcases": count,
                        "bytes": length,
                        "sha256": digest.hexdigest(),
                    }
                )

    def finish(self, manifest):
        if sum(shard["testcases"] for shard in self.shards) != manifest["testcases"]:
            raise ValueError("manifest/shard case count mismatch")
        manifest["shards"] = self.shards
        with self.file("manifest.json") as emit:
            emit(
                (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
            )
        if self.check:
            expected = {"manifest.json", *(s["path"] for s in self.shards)}
            actual = {
                p.relative_to(self.directory).as_posix()
                for p in self.directory.rglob("*")
                if p.is_file()
            }
            if expected != actual:
                raise ValueError(
                    f"unexpected or missing files: {sorted(expected ^ actual)}"
                )


@contextmanager
def _destination(path, check, budget):
    if check:
        if not path.is_dir():
            raise ValueError(f"missing corpus: {path}")
        yield _Output(path, True, budget)
        return
    if path.exists() or path.is_symlink():
        raise ValueError(f"refusing to overwrite {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent, prefix=".disagen-") as temp:
        stage = Path(temp) / "corpus"
        yield _Output(stage, False, budget)
        if path.exists() or path.is_symlink():
            raise ValueError(f"refusing to overwrite {path}")
        stage.rename(path)


def _roots(value):
    try:
        start, end = value.split(":")
        return int(start, 0), int(end, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected START:END") from exc


def _parse(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    add_spec_arguments(parser)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--out", type=Path, help="New corpus directory (normally under build/)"
    )
    action.add_argument(
        "--count-only",
        action="store_true",
        help="Report coverage without loading Capstone",
    )
    action.add_argument("--id-map", type=Path, help="Generate C enum map entries")
    parser.add_argument(
        "--check", action="store_true", help="Compare existing output without writing"
    )
    parser.add_argument(
        "--baseline", type=Path, help="Frozen shared library file for --out"
    )
    parser.add_argument(
        "--coverage",
        choices=("full", "compact"),
        help="All encoding structures or a global ID and operand addressing-mode cover (default)",
    )
    parser.add_argument(
        "--profile", action="append", help="Declared profile; repeat to select several"
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--per-profile",
        action="store_true",
        help="Cover each compact ID and addressing mode separately per physical CPU",
    )
    scope.add_argument(
        "--same-result",
        action="store_true",
        help="Only merge compact cases with identical bytes and results across CPUs",
    )
    parser.add_argument(
        "--roots",
        type=_roots,
        metavar="START:END",
        help="Half-open first-unit interval",
    )
    parser.add_argument(
        "--streams",
        action="store_true",
        help="Frame compact cases, or add sentinel streams in full coverage",
    )
    parser.add_argument(
        "--shard-size", type=int, help="Maximum cases per YAML (default 1024)"
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        help="Output limit including the manifest (default 1 GiB)",
    )
    args = parser.parse_args(argv)
    if bool(args.out) != bool(args.baseline):
        parser.error("--out and --baseline must be specified together")
    if args.count_only and args.check:
        parser.error("--count-only cannot use --check")
    if args.max_bytes is not None and not args.out:
        parser.error("--max-bytes requires --out")
    if args.id_map and (
        args.profile
        or args.per_profile
        or args.same_result
        or args.roots
        or args.coverage
        or args.streams
        or args.shard_size is not None
    ):
        parser.error("--id-map cannot use corpus selection options")
    if args.shard_size is None:
        args.shard_size = 1024
    if args.max_bytes is None:
        args.max_bytes = 1 << 30
    if args.shard_size <= 0 or args.max_bytes <= 0:
        parser.error("--shard-size and --max-bytes must be positive")
    args.root = args.root.resolve()
    args.spec = args.spec.resolve()
    if args.out and args.out.resolve().is_relative_to(args.root / "tests"):
        parser.error("generated corpora must be outside tests/")
    return args


def _run(args):
    spec = load_arch_spec(args.spec, args.root)
    verified = build_and_verify(spec)
    if args.id_map:
        return 0 if _check_or_write(args.id_map, _id_map(spec), args.check) else 1
    selection = select(
        spec,
        args.profile or (),
        args.roots,
        args.coverage or "compact",
        args.streams,
        per_profile=args.per_profile,
        same_result=args.same_result,
    )
    if spec.target["prefix"] == "M68K":
        adapter = M68KAdapter(spec)
    elif args.count_only:
        adapter = Adapter(spec)
    else:
        raise ValueError(f"no YAML adapter for {spec.target['prefix']}")
    if args.count_only:
        reports = count_space(spec, verified, adapter, selection)
        print(json.dumps(_summary(selection, reports, args.shard_size), sort_keys=True))
        return 0
    reports = {}
    vectors = iter_vectors(spec, verified, adapter, selection, reports=reports)
    with _destination(args.out, args.check, args.max_bytes) as output:
        baseline = Baseline(args.root, args.baseline, spec, adapter)
        hashes = _input_hashes(args.spec, args.root)
        output.write(vectors, baseline, args.shard_size)
        if _sha256(args.baseline) != baseline.metadata[
            "sha256"
        ] or hashes != _input_hashes(args.spec, args.root):
            raise ValueError("baseline or specification changed during generation")
        manifest = {
            "format_version": 1,
            "inputs": hashes,
            "baseline": baseline.metadata,
            **_summary(selection, reports, args.shard_size),
        }
        output.finish(manifest)
    verb = "Checked" if args.check else "Generated"
    print(
        f"{verb} {manifest['testcases']} cases in {manifest['shard_count']} shards: {args.out}"
    )
    return 0


def main(argv=None):
    args = _parse(argv)
    try:
        return _run(args)
    except (ValueError, OSError, ImportError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
