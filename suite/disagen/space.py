"""Specification-side instruction space and concrete stream interpreter."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal, NamedTuple

from .pattern import FieldSpec, UnitPattern, extract_field_py
from .spec import ArchSpec, RuleSpec, expand_feature_closure, expand_feature_expr
from .verify import VerifiedSpec, _rule_active_in_profile, _rule_matches_root


@dataclass(frozen=True)
class Profile:
    names: tuple[str, ...]
    endian: Literal["big", "little"]
    bits: tuple[str, ...]
    features: frozenset[str]

    @property
    def name(self) -> str:
        return self.names[0]

    @property
    def options(self) -> tuple[str, ...]:
        return ("CS_OPT_DETAIL", f"CS_MODE_{self.endian.upper()}_ENDIAN", *self.bits)


@dataclass(frozen=True)
class Selection:
    profiles: tuple[Profile, ...]
    roots: range
    coverage: str = "compact"
    streams: bool = False
    per_profile: bool = False
    same_result: bool = False

    @property
    def global_cover(self) -> bool:
        return self.cross_profile and not self.same_result

    @property
    def cross_profile(self) -> bool:
        return (
            self.coverage == "compact"
            and not self.per_profile
            and len(self.profiles) > 1
        )


def select(
    spec: ArchSpec,
    names: Iterable[str] = (),
    roots: tuple[int, int] | None = None,
    coverage: str = "compact",
    streams: bool = False,
    *,
    per_profile: bool = False,
    same_result: bool = False,
) -> Selection:
    if coverage not in ("full", "compact"):
        raise ValueError(f"unknown coverage: {coverage}")
    if per_profile and same_result:
        raise ValueError("--per-profile and --same-result are mutually exclusive")
    if (per_profile or same_result) and coverage != "compact":
        raise ValueError("--per-profile and --same-result require compact coverage")
    width = int(spec.encoding["unit_bits"])
    if roots is None:
        if width == 32:
            raise ValueError("32-bit roots require an explicit --roots START:END")
        roots = (0, 1 << width)
    start, end = roots
    if not 0 <= start < end <= 1 << width:
        raise ValueError(f"invalid {width}-bit root interval: {start}:{end}")
    if spec.feature_bits and not spec.profiles:
        raise ValueError("architectures with features must declare profiles")
    declared = spec.profiles or {"default": []}
    requested = sorted(set(names or declared))
    order = spec.encoding["endian"]
    orders = ("big", "little") if order == "bi" else (order,)
    buckets: dict[
        tuple[tuple[str, ...], Literal["big", "little"]],
        tuple[list[str], frozenset[str]],
    ] = {}
    for name in requested:
        if name not in declared or not re.fullmatch(r"[\w-]+", name):
            raise ValueError(f"unknown or invalid profile: {name}")
        raw = expand_feature_expr(
            declared[name], spec.feature_groups, set(spec.feature_bits)
        )
        bits = tuple(dict.fromkeys(v for k, v in spec.feature_bits.items() if k in raw))
        features = frozenset(expand_feature_closure(raw, spec.feature_implies))
        for endian in orders:
            label = name if len(orders) == 1 else f"{name}-{endian}"
            aliases, closure = buckets.setdefault((bits, endian), ([], features))
            if closure != features:
                raise ValueError(f"ambiguous feature aliases for {label}")
            aliases.append(label)
    profiles = tuple(
        Profile(tuple(aliases), endian, bits, closure)
        for (bits, endian), (aliases, closure) in buckets.items()
    )
    return Selection(
        profiles, range(start, end), coverage, streams, per_profile, same_result
    )


def instruction_ids(spec: ArchSpec) -> set[str]:
    return {
        symbol
        for symbol in spec.enums["insn"]
        if not symbol.endswith(("_INVALID", "_ENDING"))
    }


def _identity(
    spec: ArchSpec, rule: RuleSpec, fields: dict[str, int]
) -> tuple[str, int | None]:
    expr = rule.insn_expr
    if expr is None:
        raise ValueError(f"{rule.rule_id}: missing instruction expression")
    if expr.kind == "fixed":
        return expr.value, None
    assert expr.index is not None
    index = fields[expr.index]
    if expr.kind == "table":
        return spec.tables[expr.value].raw["entries"][index], index
    if expr.kind == "enum_offset":
        ids = spec.enums["insn"]
        return ids[ids.index(expr.value) + index], index
    raise ValueError(f"{rule.rule_id}: unknown instruction expression {expr.kind}")


class Consumption(NamedTuple):
    end: int
    modes: tuple[str | None, ...] = ()
    forms: tuple[str, ...] = ()
    reads: tuple[int, ...] = ()
    reason: str | None = None


class Instruction(NamedTuple):
    rule_id: str
    id: str
    size: int
    address: int
    groups: tuple[str, ...]
    modes: tuple[str | None, ...]
    selector_index: int | None
    forms: tuple[str, ...] = ()
    reads: tuple[int, ...] = ()

    @property
    def operand_count(self) -> int:
        return len(self.modes)


class Prediction(NamedTuple):
    insns: tuple[Instruction, ...]
    reason: str | None = None
    stopped_at: str | None = None


class Vector(NamedTuple):
    profile: Profile
    root: int
    data: bytes
    address: int
    prediction: Prediction
    labels: tuple[str, ...] = ()
    shared: tuple[Vector, ...] = ()


class CompactCover:
    """Independent set cover per instruction ID and byte order."""

    def __init__(self):
        self.choices: dict[tuple[str, str], dict[frozenset[tuple[int, str]], int]] = (
            defaultdict(dict)
        )
        self.samples: list[Vector] = []

    def add(self, vector: Vector) -> int:
        insn = vector.prediction.insns[0]
        signature = frozenset((i, m) for i, m in enumerate(insn.modes) if m)
        # Different bytes with the same signature have identical gain at every step.
        choices = self.choices[vector.profile.endian, insn.id]
        if signature not in choices:
            choices[signature] = len(self.samples)
            self.samples.append(vector)
        return choices[signature]

    def choose(self) -> tuple[list[int], int]:
        selected: set[int] = set()
        total = 0
        for choices in self.choices.values():
            missing = {target for signature in choices for target in signature}
            total += len(missing) or 1
            if not missing:
                selected.add(choices[frozenset()])
            chosen = []
            uses = Counter()
            while missing:
                best = max(choices, key=lambda modes: len(missing.intersection(modes)))
                missing.difference_update(best)
                chosen.append(best)
                uses.update(best)
            # Later picks can make an earlier tie-break redundant.
            for signature in reversed(chosen):
                if all(uses[goal] > 1 for goal in signature):
                    uses.subtract(signature)
                else:
                    selected.add(choices[signature])
        return sorted(selected), total


class Variant(NamedTuple):
    data: bytes = b""
    modes: tuple[str | None, ...] = ()
    forms: tuple[str, ...] = ()
    reads: tuple[int, ...] = ()
    reason: str | None = None


class Choice(NamedTuple):
    label: str
    # Field name, observed bits in field coordinates, value.
    parts: tuple[tuple[str, int, int], ...]


def axis(
    field: FieldSpec, values: Iterable[int] | None = None, mask: int | None = None
):
    if mask is None:
        mask = (1 << field.width) - 1
    if values is None:
        values = range(1 << field.width)
    return tuple(Choice(f"{field.name}={v}", ((field.name, mask, v),)) for v in values)


class Adapter:
    """Default for operand-free ISAs. Unknown actions are not zero-byte operands."""

    def __init__(self, spec: ArchSpec):
        self.spec = spec
        self._constrained_roots = defaultdict(dict)
        if spec.target.get("fallback_fn"):
            raise ValueError("target fallback_fn needs an architecture adapter")
        for rule in spec.rules:
            if rule.action_kind not in ("none", "operands"):
                raise ValueError(
                    f"{rule.rule_id}: unsupported action {rule.action_kind}"
                )
            for field, _ in rule.constrain:
                if all(s.unit_idx == 0 for s in field.segments):
                    root = rule.units[0]
                    self._constrained_roots[root.mask][root.match] = rule.rule_id
                    break
            self.validate(rule)

    def root_miss(self, root):
        for mask, rules in self._constrained_roots.items():
            if (root & mask) in rules:
                return "constraint", rules[root & mask]
        return "unmatched", None

    def validate(self, rule: RuleSpec) -> None:
        if rule.op_calls or rule.post_call:
            raise ValueError(f"{rule.rule_id}: operand decoder needs an adapter")

    def root_classes(
        self, rule: RuleSpec
    ) -> Iterable[tuple[FieldSpec, tuple[object, ...] | None]]:
        # Preserve all operand inputs unless an adapter can prove equivalence.
        for call in (*rule.op_calls, rule.post_call):
            if call:
                for name in call.args:
                    if name in rule.fields:
                        yield rule.fields[name], None

    def axes(self, rule: RuleSpec, compact: bool) -> Iterable[tuple[Choice, ...]]:
        return ()

    def variants(
        self, rule: RuleSpec, fields: dict[str, int], profile: Profile, compact: bool
    ) -> Iterable[Variant]:
        return (Variant(),)

    def consume(
        self,
        rule: RuleSpec,
        fields: dict[str, int],
        profile: Profile,
        data: bytes,
        offset: int,
    ) -> Consumption:
        return Consumption(offset)

    def boundaries(
        self, rule, fields, variant, profile, seen
    ) -> Iterable[tuple[str, str | None, int | bytes]]:
        return ()

    def frame(self, data: bytes) -> tuple[bytes, bytes]:
        raise ValueError("streams need architecture-specific sentinels")


def _candidates(spec: ArchSpec, verified: VerifiedSpec, root: int):
    if verified.slot_rules:
        return verified.slot_rules[root]
    return [r for r in verified.sorted_rules if _rule_matches_root(r, root, spec)]


def _end(unit: UnitPattern) -> int:
    return unit.byte_offset + unit.bits // 8


def _fields(rule: RuleSpec, values: list[int]) -> dict[str, int]:
    return {
        name: extract_field_py(field, values) for name, field in rule.fields.items()
    }


def _match(spec, verified, adapter, profile, data, address):
    width = spec.encoding["unit_bits"] // 8
    if len(data) < width:
        return None, "short-root", None
    root = int.from_bytes(data[:width], profile.endian)
    candidates = _candidates(spec, verified, root)
    if not candidates:
        return None, *adapter.root_miss(root)
    reason, last = "unmatched", None
    for rule in candidates:
        last = rule.rule_id
        values = [root]
        active = _rule_active_in_profile(rule, profile.features)
        hard_first = rule.tail_mode == "HARD_FIRST"
        failure = None
        for i, unit in enumerate(rule.units[1:], 1):
            if hard_first and i == 2 and not active:
                break
            if len(data) < _end(unit):
                failure = "short-tail"
                break
            val = int.from_bytes(data[unit.byte_offset : _end(unit)], profile.endian)
            if val & unit.mask != unit.match:
                failure = "tail"
                break
            values.append(val)
            for field, name in rule.constrain:
                if max(s.unit_idx for s in field.segments) == i and (
                    extract_field_py(field, values) not in spec.type_sets[name].values
                ):
                    failure = "constraint"
                    break
            if failure:
                break
        if failure:
            if rule.tail_mode != "SOFT":
                return None, failure, last
            reason = failure
            continue
        if not active:
            reason = "feature"
            continue
        if rule.action_kind == "none":
            return None, "undecoded", last
        for unit in rule.ext_units:
            if len(data) < _end(unit):
                return None, "short-ext", last
            values.append(
                int.from_bytes(data[unit.byte_offset : _end(unit)], profile.endian)
            )
        fields = _fields(rule, values)
        ident, index = _identity(spec, rule, fields)
        if ident.endswith("_INVALID"):
            return None, "invalid-id", last
        offset = _end((rule.ext_units or rule.units)[-1])
        result = adapter.consume(rule, fields, profile, data, offset)
        if result.reason:
            return None, result.reason, last
        groups = tuple(
            symbol for key, symbol in spec.groups.items() if key in rule.groups
        )
        return (
            Instruction(
                last,
                ident,
                result.end,
                address,
                groups,
                result.modes,
                index,
                result.forms,
                result.reads,
            ),
            None,
            None,
        )
    return None, reason, last


def predict(
    spec: ArchSpec,
    verified: VerifiedSpec,
    adapter: Adapter,
    profile: Profile,
    data: bytes,
    address: int = 0x1000,
) -> Prediction:
    """Interpret an exact buffer, without consulting the enumerator's intended winner."""
    insns = []
    while data:
        insn, reason, rule = _match(spec, verified, adapter, profile, data, address)
        if insn is None:
            return Prediction(tuple(insns), reason, rule)
        if not 0 < insn.size <= len(data):
            raise ValueError(f"{insn.rule_id}: invalid consumption {insn.size}")
        insns.append(insn)
        address += insn.size
        data = data[insn.size :]
    return Prediction(tuple(insns))


# Stream byte zero occupies the least significant byte. Units of different
# widths that overlap in the input therefore share the same bit coordinates.
class _Cube(NamedTuple):
    mask: int
    value: int

    def bind(self, mask: int, value: int):
        if (self.value ^ value) & self.mask & mask:
            return None
        return _Cube(self.mask | mask, self.value | value)


def _stream(value: int, unit: UnitPattern, order: Literal["big", "little"]) -> int:
    return int.from_bytes(value.to_bytes(unit.bits // 8, order), "little") << (
        8 * unit.byte_offset
    )


def _deposit(
    field: FieldSpec, units, order: Literal["big", "little"], bits: int
) -> int:
    result = 0
    for seg in field.segments:
        part = (bits >> seg.dst_lo) & ((1 << seg.width) - 1)
        result |= _stream(part << seg.src_lo, units[seg.unit_idx], order)
    return result


def _split(
    cube: _Cube,
    mask: int,
    values: tuple[int, ...],
    hits: list[_Cube],
    misses: list[_Cube],
):
    """Intersect and subtract a masked value set, leaving disjoint residual cubes."""
    fixed = cube.mask & mask
    if fixed:
        values = tuple(v for v in values if not (cube.value ^ v) & fixed)
    free = mask & ~cube.mask
    if not values:
        misses.append(cube)
    elif len(values) == 1 << free.bit_count():
        hits.append(cube)
    elif len(values) == 1:
        value = values[0]
        while free:
            bit = free & -free
            free ^= bit
            misses.append(_Cube(cube.mask | bit, cube.value | (~value & bit)))
            cube = _Cube(cube.mask | bit, cube.value | (value & bit))
        hits.append(cube)
    else:
        bit = free & -free
        for b in (0, bit):
            _split(_Cube(cube.mask | bit, cube.value | b), mask, values, hits, misses)


class _Seed(NamedTuple):
    rule: RuleSpec
    cube: _Cube
    low: int
    high: int | None
    labels: tuple[str, ...]


def _checks(spec, rule, order):
    for idx, unit in enumerate(rule.units[1:], 1):
        yield idx, _end(unit), _stream(unit.mask, unit, order), (
            _stream(unit.match, unit, order),
        ), "tail"
        for field, name in rule.constrain:
            if max(seg.unit_idx for seg in field.segments) == idx:
                mask = _deposit(field, rule.units, order, (1 << field.width) - 1)
                allowed = tuple(
                    _deposit(field, rule.units, order, value)
                    for value in sorted(spec.type_sets[name].values)
                )
                yield idx, _end(unit), mask, allowed, "constraint"


def _axes(rule, adapter, compact, order):
    units = rule.units + rule.ext_units
    axes = list(adapter.axes(rule, compact))
    expr = rule.insn_expr
    if expr and expr.index:
        field = rule.fields[expr.index]
        if any(seg.unit_idx for seg in field.segments):
            domain = next(
                (
                    sorted(adapter.spec.type_sets[name].values)
                    for f, name in rule.constrain
                    if f == field
                ),
                None,
            )
            axes.insert(0, axis(field, domain))
    for choices in axes:
        parts = []
        for label, bindings in choices:
            mask = value = 0
            for name, bits, val in bindings:
                field = rule.fields[name]
                mask |= _deposit(field, units, order, bits)
                value |= _deposit(field, units, order, val)
            parts.append((label, mask, value))
        yield parts


def _seeds(rule, cubes, axes, low, high, labels=()):
    if not cubes:
        return
    if axes:
        for label, mask, value in axes[0]:
            bound = [b for c in cubes if (b := c.bind(mask, value)) is not None]
            yield from _seeds(rule, bound, axes[1:], low, high, labels + (label,))
        return
    # If a preceding match looks inside operand bytes, its residual restrictions
    # must still be applied to the eventual payload (e.g. a nonzero displacement).
    end = _end((rule.ext_units or rule.units)[-1])
    if high is not None and end >= high:
        return
    suffixes = set()
    for cube in sorted(cubes, key=lambda c: c.value):
        key = (cube.mask >> (8 * end), cube.value >> (8 * end))
        if key not in suffixes:
            suffixes.add(key)
            yield _Seed(rule, cube, low, high, labels)


class _Partitions:
    def __init__(self, spec, verified, adapter, profile, compact):
        self.spec, self.verified = spec, verified
        self.profile, self.compact = profile, compact
        self.adapter = adapter
        self.width = spec.encoding["unit_bits"] // 8
        self.order = profile.endian
        self.rules = {r.rule_id: r for r in verified.sorted_rules}
        self.active = {
            k
            for k, r in self.rules.items()
            if _rule_active_in_profile(r, profile.features)
        }
        self.checks = {
            k: tuple(_checks(spec, r, self.order)) for k, r in self.rules.items()
        }
        self.axes = {
            k: tuple(_axes(r, adapter, compact, self.order))
            for k, r in self.rules.items()
        }
        self.seen = set()
        self.reached = set()
        self.blockers = defaultdict(set)
        self.compile = lru_cache(maxsize=512)(self._compile)
        self.root_mask = lru_cache(maxsize=512)(self._root_mask)
        self.classes = {
            k: tuple(adapter.root_classes(r)) for k, r in self.rules.items()
        }
        self.projection = lru_cache(maxsize=512)(self._projection)

    def _root_mask(self, ids):
        mask = 0
        for key in ids:
            for _, _, bits, _, _ in self.checks[key]:
                mask |= bits
            for choices in self.axes[key]:
                for _, bits, _ in choices:
                    mask |= bits
        return mask & ((1 << (8 * self.width)) - 1)

    def _projection(self, ids):
        mask = self.root_mask(ids)
        lookups = {}
        for key in ids:
            if key not in self.active:
                continue
            rule = self.rules[key]
            fields = list(self.classes[key])
            if rule.insn_expr and rule.insn_expr.index:
                fields.append((rule.fields[rule.insn_expr.index], None))
            for field, classes in fields:
                if classes is not None and all(s.unit_idx == 0 for s in field.segments):
                    lookups[field] = classes
                else:
                    for s in field.segments:
                        if s.unit_idx == 0:
                            mask |= _stream(
                                ((1 << s.width) - 1) << s.src_lo,
                                rule.units[0],
                                self.order,
                            )
        return mask, tuple(lookups.items())

    def for_root(self, root, raw, reuse):
        ids = tuple(r.rule_id for r in _candidates(self.spec, self.verified, root))
        value = int.from_bytes(raw, "little")
        key = None
        if reuse:
            mask, lookups = self.projection(ids)
            classes = tuple(
                table[extract_field_py(field, (root,))] for field, table in lookups
            )
            key = ids, value & mask, classes
            if not ids and not self.compact:
                key = (self.adapter.root_miss(root)[0],)
        return key, self.compile(ids, value & self.root_mask(ids))

    def _record_blockers(self, key, prior):
        # Only regions actually consumed by an earlier rule can block this one.
        for winner, cubes in prior:
            for _, _, mask, allowed, _ in self.checks[key]:
                hits = []
                for cube in cubes:
                    _split(cube, mask, allowed, hits, [])
                cubes = hits
                if not cubes:
                    break
            if cubes:
                self.blockers[key].add(winner)

    def _compile(self, ids, bound):
        self.seen.update(ids)
        base = _Cube((1 << (8 * self.width)) - 1, bound)
        # At shorter fetch depths a longer soft rule can miss and expose a
        # different instruction. Do not simulate those buffers by zero filling.
        ends = sorted(
            {self.width} | {end for k in ids for _, end, *_ in self.checks[k]}
        )
        seeds, negatives, probes = [], {}, {}
        for i, depth in enumerate(ends):
            high = ends[i + 1] if i + 1 < len(ends) else None
            pending = [base]
            prior = []
            for key in ids:
                rule = self.rules[key]
                active = key in self.active
                if not active and rule.tail_mode in ("NONE", "SOFT"):
                    continue
                if not pending and high is not None:
                    break
                hits, rest = pending, []
                for idx, end, mask, allowed, why in self.checks[key]:
                    if rule.tail_mode == "HARD_FIRST" and idx > 1 and not active:
                        break
                    passed, failed = [], []
                    if end > depth:
                        failed = hits
                        why = "short-tail"
                    else:
                        for cube in hits:
                            _split(cube, mask, allowed, passed, failed)
                    if failed:
                        if rule.tail_mode == "SOFT":
                            rest.extend(failed)
                            if not self.compact and why != "short-tail":
                                probes.setdefault((key, why), (depth, failed[0].value))
                        else:
                            if high is None:
                                prior.append((key, failed))
                            if not self.compact:
                                negatives.setdefault(
                                    (key, why), (depth, failed[0].value)
                                )
                    hits = passed
                    if not hits:
                        break
                if not active:
                    rest.extend(hits)
                elif hits:
                    if high is None:
                        prior.append((key, hits))
                    if rule.action_kind == "none":
                        self.reached.add(key)
                        if not self.compact:
                            negatives.setdefault(
                                (key, "undecoded"), (depth, hits[0].value)
                            )
                    else:
                        seeds.extend(_seeds(rule, hits, self.axes[key], depth, high))
                elif high is None:
                    self._record_blockers(key, prior)
                pending = rest
            if pending and not self.compact:
                negatives.setdefault(
                    ("", "unmatched", depth), (depth, pending[0].value)
                )
        return seeds, tuple(dict.fromkeys(negatives.values())), probes

    def diagnostics(self, roots):
        selected = self.seen.copy()
        for root, pruned in self.verified.pruned_by.items():
            if root in roots:
                selected.update(pruned)
                for key, blockers in pruned.items():
                    self.blockers[key].update(blockers)
        if len(roots) == 1 << (8 * self.width):
            selected.update(self.rules)
        missing = {}
        for key in sorted(selected - self.reached):
            if key not in self.active:
                missing[key] = {"reason": "feature"}
            elif self.blockers[key]:
                missing[key] = {"reason": "shadowed", "by": sorted(self.blockers[key])}
            else:
                missing[key] = {"reason": "unsatisfiable"}
        return missing


def _seed_fields(rule, data, order):
    return _fields(
        rule,
        [
            int.from_bytes(data[u.byte_offset : _end(u)], order)
            for u in rule.units + rule.ext_units
        ],
    )


def _change_field(rule, prefix, order, name, value):
    field = rule.fields[name]
    units = rule.units + rule.ext_units
    mask = _deposit(field, units, order, (1 << field.width) - 1)
    raw = int.from_bytes(prefix, "little") & ~mask
    raw |= _deposit(field, units, order, value)
    changed = raw.to_bytes(len(prefix), "little")
    if _seed_fields(rule, changed, order)[name] != value:
        raise ValueError(f"{rule.rule_id}: cannot encode {name}={value}")
    return changed


class _Catalog:
    def __init__(self):
        self.rules = set()
        self.indices = set()
        self.ids = set()
        self.branches = set()
        self.modes = defaultdict(set)

    def add(self, rule, ident, index, modes, forms):
        self.rules.add(rule)
        self.ids.add(ident)
        if index is not None:
            self.indices.add((rule, index))
        self.branches.update((rule, i, case) for i, case in enumerate(forms))
        self.modes[ident].update((i, mode) for i, mode in enumerate(modes) if mode)

    def record(self, vector):
        for insn in vector.prediction.insns:
            if insn.address == 0x1000:
                self.add(
                    insn.rule_id, insn.id, insn.selector_index, insn.modes, insn.forms
                )
                break

    def merge_modes(self, endian, other):
        before = self.count()
        for ident, modes in other.modes.items():
            self.modes[endian, ident].update(modes)
        return self.count() - before

    def count(self):
        return sum(len(modes) or 1 for modes in self.modes.values())


def _framed(spec, verified, adapter, vector, counts, compact):
    before, after = adapter.frame(vector.data)
    data = before + vector.data + after
    address = vector.address - len(before)
    result = predict(spec, verified, adapter, vector.profile, data, address)
    label = "stream"
    if vector.prediction.insns[0] not in result.insns:
        counts["lookahead"] += 1
        if compact:
            return vector
        label = "lookahead"
    return Vector(
        vector.profile, vector.root, data, address, result, (label, *vector.labels)
    )


class _ProfileSpace:
    def __init__(self, spec, verified, adapter, selection, profile):
        self.spec, self.verified = spec, verified
        self.adapter, self.profile = adapter, profile
        self.selection = selection
        self.compact = selection.coverage == "compact"
        self.parts = _Partitions(spec, verified, adapter, profile, self.compact)
        self.cover = CompactCover()
        self.expected, self.written = _Catalog(), _Catalog()
        self.boundaries, self.layouts, self.short, self.probes = (
            set(),
            set(),
            set(),
            set(),
        )
        self.negatives = Counter()
        self.counts = Counter()
        self.outcomes = Counter()

    def _vector(self, root, data, labels):
        result = predict(self.spec, self.verified, self.adapter, self.profile, data)
        return Vector(self.profile, root, data, 0x1000, result, labels)

    def _stream(self, vector):
        return _framed(
            self.spec, self.verified, self.adapter, vector, self.counts, self.compact
        )

    def _extras(self, vector, rule, fields, prefix, variant):
        key = rule.rule_id, variant.reads, variant.forms
        if key not in self.layouts:
            self.layouts.add(key)
            for size in range(1, len(vector.data)):
                yield self._vector(
                    vector.root, vector.data[:size], ("truncated", rule.rule_id)
                )
            if self.selection.streams:
                yield self._stream(vector)
        for tag, name, value in self.adapter.boundaries(
            rule, fields, variant, self.profile, self.boundaries
        ):
            if name is None:
                data = prefix + value
            else:
                data = (
                    _change_field(rule, prefix, self.profile.endian, name, value)
                    + variant.data
                )
            changed = self._vector(vector.root, data, (tag, rule.rule_id))
            if (
                changed.prediction.insns
                and changed.prediction.insns[0].rule_id != rule.rule_id
            ):
                winner = changed.prediction.insns[0].rule_id
                self.outcomes[f"{rule.rule_id} -> {winner}"] += 1
            yield changed

    def _root(self, root, raw, partition, primary):
        width, order = self.parts.width, self.profile.endian
        seeds, negatives, probes = partition
        targets = set()
        for rule, cube, low, high, labels in seeds:
            end = _end((rule.ext_units or rule.units)[-1])
            prefix = raw + (
                cube.value >> (8 * width) & ((1 << (8 * (end - width))) - 1)
            ).to_bytes(end - width, "little")
            fields = _seed_fields(rule, prefix, order)
            ident, index = _identity(self.spec, rule, fields)
            mask, value = cube.mask >> (8 * end), cube.value >> (8 * end)
            variants = self.adapter.variants(rule, fields, self.profile, self.compact)
            if not variants:
                raise ValueError(f"{rule.rule_id}: missing operand variants")
            for variant in variants:
                size = end + len(variant.data)
                if size < low or (high is not None and size >= high):
                    continue
                reason = "invalid-id" if ident.endswith("_INVALID") else variant.reason
                key = (rule.rule_id, index, labels, variant.forms, reason)
                if key in targets:
                    continue
                targets.add(key)
                self.parts.reached.add(rule.rule_id)
                if reason:
                    if self.compact:
                        continue
                else:
                    self.expected.add(
                        rule.rule_id, ident, index, variant.modes, variant.forms
                    )
                payload = variant.data
                if mask:
                    adjusted = (int.from_bytes(payload, "little") & ~mask) | value
                    payload = adjusted.to_bytes(len(payload), "little")
                vector = self._vector(root, prefix + payload, (rule.rule_id, *labels))
                result = vector.prediction
                if reason:
                    valid = (
                        not result.insns
                        and result.reason == reason
                        and result.stopped_at == rule.rule_id
                    )
                else:
                    valid = (
                        len(result.insns) == 1
                        and result.reason is None
                        and result.insns[0].rule_id == rule.rule_id
                        and result.insns[0].id == ident
                        and result.insns[0].selector_index == index
                        and result.insns[0].modes == variant.modes
                        and result.insns[0].forms == variant.forms
                        and result.insns[0].reads == variant.reads
                    )
                if not valid:
                    raise ValueError(
                        f"{self.profile.name} {vector.data.hex()}: missing witness for "
                        f"{key} ({ident}, {variant}); predicted {result}"
                    )
                primary[vector.data] = reason
                yield vector
                if not reason and not self.compact:
                    yield from self._extras(vector, rule, fields, prefix, variant)
        if not self.compact:
            for size, value in negatives:
                data = raw + value.to_bytes(size, "little")[width:]
                vector = self._vector(root, data, ("reject",))
                if vector.prediction.insns:
                    raise ValueError(
                        f"expected a rejection for {data.hex()}: {vector.prediction}"
                    )
                primary[data] = vector.prediction.reason
                yield vector
            for tag, (size, value) in probes.items():
                if tag not in self.probes:
                    self.probes.add(tag)
                    data = raw + value.to_bytes(size, "little")[width:]
                    yield self._vector(root, data, ("probe", *tag))
        self.counts["targets"] += len(targets) + (0 if self.compact else len(negatives))
        self.counts["covered"] += len(primary)
        if not self.compact and len(primary) != len(targets) + len(negatives):
            raise ValueError(
                f"{self.profile.name}: overlapping structural witnesses at {root:#x}"
            )

    def _record(self, vector):
        self.counts["testcases"] += 1
        if not vector.prediction.insns:
            self.negatives[vector.prediction.reason] += 1
        self.written.record(vector)
        return vector

    def vectors(self, count_only=False):
        reuse = count_only or self.compact
        cache = {}
        for root in self.selection.roots:
            raw = root.to_bytes(self.parts.width, self.profile.endian)
            bucket, partition = self.parts.for_root(root, raw, reuse)
            if bucket in cache:
                # Only pure data or register numbers differ. First-occurrence
                # boundaries and truncations were already counted on the miss.
                n, reasons = cache[bucket]
                self.counts["candidates"] += n
                self.counts["unique"] += n
                if not self.compact:
                    self.counts["roots_written"] += 1
                    self.counts["testcases"] += n
                    self.counts["targets"] += n
                    self.counts["covered"] += n
                    self.negatives.update(reasons)
                continue
            unique, primary = {}, {}
            for vector in self._root(root, raw, partition, primary):
                self.counts["candidates"] += 1
                if len(vector.data) < self.parts.width:
                    if vector.data in self.short:
                        continue
                    self.short.add(vector.data)
                key = vector.address, vector.data
                if key in unique:
                    old = unique[key]
                    labels = tuple(dict.fromkeys(old.labels + vector.labels))
                    unique[key] = old._replace(labels=labels)
                else:
                    unique[key] = vector
            self.counts["unique"] += len(unique)
            if reuse:
                if len(cache) == 4096:
                    cache.clear()
                cache[bucket] = len(primary), Counter(
                    reason for reason in primary.values() if reason
                )
            if self.compact:
                for vector in unique.values():
                    self.cover.add(vector)
            else:
                if not any(len(v.data) >= self.parts.width for v in unique.values()):
                    raise ValueError(
                        f"{self.profile.name}: no witness for root {root:#x}"
                    )
                self.counts["roots_written"] += 1
                for vector in unique.values():
                    yield self._record(vector)
        if not self.compact and not self.short and self.parts.width > 1:
            root = self.selection.roots.start
            data = root.to_bytes(self.parts.width, self.profile.endian)
            self.counts["candidates"] += 1
            self.counts["unique"] += 1
            yield self._record(self._vector(root, data[:1], ("short-root",)))
        if self.selection.global_cover:
            # A locally redundant signature can be the best global choice.
            # Keep one witness per signature until all CPUs have contributed.
            for vector in self.cover.samples:
                yield self._record(vector)
        elif self.compact:
            selected, total = self.cover.choose()
            if total != self.expected.count():
                raise ValueError(
                    f"{self.profile.name}: incomplete addressing-mode candidates"
                )
            self.counts["roots_written"] = len(
                {self.cover.samples[i].root for i in selected}
            )
            for i in selected:
                vector = self.cover.samples[i]
                yield self._record(
                    self._stream(vector) if self.selection.streams else vector
                )

    def report(self):
        expected, written = self.expected, self.written
        if self.compact:
            targets, covered = expected.count(), written.count()
            if expected.modes != written.modes:
                raise ValueError(
                    f"{self.profile.name}: missing addressing-mode targets"
                )
        else:
            targets, covered = self.counts["targets"], self.counts["covered"]
            if self.counts["roots_written"] != len(self.selection.roots):
                raise ValueError(f"{self.profile.name}: incomplete first-word coverage")
        result = {
            "aliases": list(self.profile.names),
            "options": list(self.profile.options),
            "roots_analyzed": len(self.selection.roots),
            "roots_written": self.counts["roots_written"],
            "candidates": self.counts["candidates"],
            "unique": self.counts["unique"],
            "testcases": self.counts["testcases"],
            "targets": targets,
            "covered": covered,
            "coverage": covered / targets if targets else 1,
            "negatives": dict(self.negatives),
            "lookahead": self.counts["lookahead"],
            "boundary_winners": dict(self.outcomes),
            "unreachable": self.parts.diagnostics(self.selection.roots),
            "unproduced_ids": sorted(instruction_ids(self.spec) - expected.ids),
        }
        for name in ("rules", "indices", "ids", "branches"):
            result[name] = {
                "reachable": len(getattr(expected, name)),
                "written": len(getattr(written, name) & getattr(expected, name)),
            }
        return result


def _result_key(vector, rules):
    # Same bytes can select different rules. Compare the resolved actions, not
    # the source rule names, and include every instruction in a framed stream.
    results = []
    for insn in vector.prediction.insns:
        rule = rules[insn.rule_id]
        start = insn.address - vector.address
        fields = _seed_fields(rule, vector.data[start:], vector.profile.endian)
        calls = tuple(
            (call.decoder, tuple(fields.get(arg, arg) for arg in call.args))
            for call in (*rule.op_calls, rule.post_call)
            if call
        )
        results.append(
            (
                insn.id,
                insn.size,
                insn.groups,
                insn.modes,
                insn.forms,
                rule.size,
                rule.op_access,
                rule.print_fmt,
                _end((rule.ext_units or rule.units)[-1]),
                calls,
            )
        )
    return vector.profile.endian, vector.address, vector.data, tuple(results)


def _representatives(
    groups: Iterable[list[tuple[int, Vector]]], reports, selection, reachable=None
) -> Iterator[Vector]:
    assigned: dict[str, list[tuple[int, Vector]]] = {name: [] for name in reports}
    shared: dict[str, Counter[str]] = defaultdict(Counter)
    # Place the least flexible groups first, then spread common instructions
    # across CPUs instead of leaving later profiles with no direct replay.
    for group in sorted(groups, key=len):
        index, owner = min(group, key=lambda item: len(assigned[item[1].profile.name]))
        name = owner.profile.name
        if selection.same_result and len(group) > 1:
            peers = tuple(v for _, v in group if v is not owner)
            for peer in peers:
                shared[peer.profile.name][name] += 1
            owner = owner._replace(shared=peers)
        assigned[name].append((index, owner))

    written = _Catalog()
    for profile in selection.profiles:
        name = profile.name
        entries = assigned[name]
        direct = _Catalog()
        roots = set()
        entries.sort()
        for _, vector in entries:
            direct.record(vector)
            roots.add(vector.root)
            yield vector
        report = reports[name]
        report["testcases"] = len(entries)
        report["roots_written"] = len(roots)
        covered = direct.count()
        coverage = covered / report["targets"] if report["targets"] else 1
        if selection.global_cover:
            report["covered"] = covered
            report["coverage"] = coverage
            report["first_written_targets"] = written.merge_modes(
                profile.endian, direct
            )
        else:
            report["shared_from"] = dict(shared[name])
            report["shared_testcases"] = sum(shared[name].values())
            report["direct_covered"] = covered
            report["direct_coverage"] = coverage
        for field in ("rules", "indices", "ids", "branches"):
            report[field]["written"] = len(getattr(direct, field))
    if reachable is not None and written.modes != reachable.modes:
        raise ValueError("missing cross-profile addressing-mode targets")


def _vectors(spec, verified, adapter, selection, reports, count_only):
    groups = defaultdict(list)
    cover = CompactCover() if selection.global_cover else None
    reachable = _Catalog()
    for profile in selection.profiles:
        space = _ProfileSpace(spec, verified, adapter, selection, profile)
        vectors = space.vectors(count_only=count_only)
        if selection.cross_profile:
            for index, vector in enumerate(vectors):
                key = (
                    cover.add(vector)
                    if cover
                    else _result_key(vector, space.parts.rules)
                )
                groups[key].append((index, vector))
        else:
            yield from vectors
        report = reports[profile.name] = space.report()
        if cover:
            report["first_reachable_targets"] = reachable.merge_modes(
                profile.endian, space.expected
            )
    if not any(report["testcases"] for report in reports.values()):
        raise ValueError("no test cases for the selected profiles and roots")
    if not selection.cross_profile:
        return
    if cover is None:
        yield from _representatives(groups.values(), reports, selection)
        return

    selected, total = cover.choose()
    if total != reachable.count():
        raise ValueError("incomplete cross-profile addressing-mode candidates")
    for vector in _representatives(
        (groups[i] for i in selected), reports, selection, reachable
    ):
        if selection.streams:
            vector = _framed(
                spec, verified, adapter, vector, reports[vector.profile.name], True
            )
        yield vector


def count_space(spec, verified, adapter, selection):
    reports = {}
    for _ in _vectors(spec, verified, adapter, selection, reports, True):
        pass
    return reports


def iter_vectors(
    spec: ArchSpec,
    verified: VerifiedSpec,
    adapter: Adapter,
    selection: Selection,
    *,
    reports=None,
) -> Iterator[Vector]:
    if reports is None:
        reports = {}
    return _vectors(spec, verified, adapter, selection, reports, False)
