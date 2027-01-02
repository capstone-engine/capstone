"""Static conflict verification, topological sorting, and root paging."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from graphlib import CycleError, TopologicalSorter

from .pattern import FieldSet, FieldSpec, UnitPattern, extract_field_py
from .spec import (
    ArchSpec,
    RuleSpec,
    expand_feature_closure,
    expand_feature_expr,
)
from .tree import NODE_BIT, SwitchNode, build_dispatch_tables, build_root_tree


def is_foldable_single_val(
    field: FieldSpec, fset: FieldSet, tail_start_unit: int = 1
) -> bool:
    """Fold only if the entire constrained value is available in one check."""

    unit = field.segments[0].unit_idx
    return (
        len(fset.values) == 1
        and unit >= tail_start_unit
        and all(s.unit_idx == unit for s in field.segments)
    )


@dataclass
class VerifiedSpec:
    sorted_rules: list[RuleSpec]
    slot_rules: list[list[RuleSpec]]
    pruned_by: dict[int, dict[str, tuple[str, ...]]]
    tail_pool: list[UnitPattern]
    tail_slice_by_rule: dict[str, tuple[int, int]]
    chains: list[int]
    nodes: list[SwitchNode]
    sub_refs: list[int]
    root_refs: list[int]
    root_ref: int
    page_dir: list[int]
    unique_pages: list[tuple[int, ...]]
    rule_ids_ordered: list[str]
    desc_id_by_rule: dict[str, int]


# Both masks and constraint values use stream bit positions.
_BitSet = tuple[int, frozenset[int]]


@dataclass(frozen=True)
class _Encoding:
    mask: int
    match: int
    end: int
    sets: tuple[_BitSet, ...] = ()

    def covers_fixed_bits(self, other: _Encoding) -> bool:
        return (
            self.end <= other.end
            and not (self.mask & ~other.mask)
            and self.match == (other.match & self.mask)
        )


def _set_status(bits: int, values: frozenset[int], mask: int, match: int) -> int | None:
    """Return unresolved bits, zero for a guaranteed match, or None on a miss."""
    if not values:
        return None
    fixed = bits & mask
    wanted = match & fixed
    free = bits ^ fixed
    if not free:
        return 0 if wanted in values else None
    if not fixed:
        # Universal sets were removed when building the encoding.
        return free
    count = sum((v & fixed) == wanted for v in values)
    if not count:
        return None
    return 0 if count == 1 << free.bit_count() else free


def _has_witness(
    a: _Encoding,
    b: _Encoding | None = None,
    root: _Encoding | None = None,
    without: tuple[_Encoding, ...] = (),
) -> bool:
    """Find a common match not covered by any excluded encoding."""
    mask, match, end, sets = a.mask, a.match, a.end, a.sets
    if b is not None:
        if (match ^ b.match) & mask & b.mask:
            return False
        mask |= b.mask
        match |= b.match
        end = max(end, b.end)
        sets += b.sets
    if root is not None:
        if (match ^ root.match) & mask & root.mask:
            return False
        mask |= root.mask
        match |= root.match
    if not sets and not without:
        return True

    # At the shortest common length, any longer exclusion necessarily fails.
    if without:
        without = tuple(e for e in without if e.end <= end)
    pending = [(mask, match)]
    while pending:
        mask, match = pending.pop()
        relevant = split = 0
        for bits, values in sets:
            free = _set_status(bits, values, mask, match)
            if free is None:
                break
            split |= relevant & free
            relevant |= free
        else:
            for e in without:
                if (match ^ e.match) & mask & e.mask:
                    continue
                unresolved = e.mask & ~mask
                for bits, values in e.sets:
                    free = _set_status(bits, values, mask, match)
                    if free is None:
                        break
                    unresolved |= free
                else:
                    if not unresolved:
                        break
                    if not split:
                        split = unresolved
            else:
                # Disjoint positive sets can be satisfied independently. Split
                # only on a shared bit or one needed to decide an exclusion.
                if not split:
                    return True
                bit = split & -split
                pending.append((mask | bit, match | bit))
                pending.append((mask | bit, match))
    return False


def _rule_strict_subset(a: _Encoding, b: _Encoding) -> bool:
    return (
        b.covers_fixed_bits(a)
        and (not b.sets or a.sets == b.sets or not _has_witness(a, without=(b,)))
        and (
            not a.covers_fixed_bits(b)
            or (a.sets != b.sets and _has_witness(b, without=(a,)))
        )
    )


def _topo_sort_rules(
    rules: list[RuleSpec], dependencies: dict[str, set[str]], context: str
) -> tuple[list[RuleSpec], dict[str, set[str]]]:
    for rule_id, targets in dependencies.items():
        for tgt in targets:
            if tgt not in dependencies:
                raise ValueError(f"{context}: '{rule_id}' refines unknown id '{tgt}'")

    refines_map: dict[str, set[str]] = {}
    try:
        for rule_id in TopologicalSorter(dependencies).static_order():
            targets = dependencies[rule_id]
            ancestors = set(targets)
            for tgt in targets:
                ancestors.update(refines_map[tgt])
            refines_map[rule_id] = ancestors
    except CycleError as exc:
        cycle = " -> ".join(exc.args[1])
        raise ValueError(f"{context}: refinement cycle: {cycle}") from None

    def sort_key(r: RuleSpec) -> tuple:
        depth = len(refines_map[r.rule_id])
        popcount = bin(r.units[0].mask).count("1")
        tail_count = len(r.units) - 1
        return (1 if r.fallback else 0, -depth, -popcount, -tail_count, r.rule_id)

    return sorted(rules, key=sort_key), refines_map


def _rule_active_in_profile(
    rule: RuleSpec, profile_closure: set[str] | frozenset[str]
) -> bool:
    return (
        not rule.req_features or not profile_closure.isdisjoint(rule.req_features)
    ) and profile_closure.isdisjoint(rule.exc_features)


def _can_coexist_without_profiles(
    rules: tuple[RuleSpec, ...],
    blockers: tuple[RuleSpec, ...],
    bit_closures: dict[str, frozenset[str]],
    reachable: Callable[[tuple[RuleSpec, ...]], bool] | None,
) -> bool:
    excluded = {bit for r in rules for bit in r.exc_features}
    pending: list[frozenset[str]] = [frozenset()]
    seen: set[frozenset[str]] = set()
    while pending:
        closure = pending.pop()
        if closure in seen or not closure.isdisjoint(excluded):
            continue
        seen.add(closure)
        for rule in rules:
            if rule.req_features and closure.isdisjoint(rule.req_features):
                needed = rule.req_features
                break
        else:
            active = tuple(r for r in blockers if _rule_active_in_profile(r, closure))
            if not active or (reachable is not None and reachable(active)):
                return True
            # Coverage can shrink only by disabling a currently active blocker.
            needed = {bit for r in active for bit in r.exc_features}
        pending.extend(closure | bit_closures[bit] for bit in needed)
    return False


def _rule_matches_root(rule: RuleSpec, opcode: int, spec: ArchSpec) -> bool:
    u0 = rule.units[0]
    if (opcode & u0.mask) != u0.match:
        return False
    if rule.constrain:
        vals = {0: opcode}
        for field, sname in rule.constrain:
            if any(s.unit_idx > 0 for s in field.segments):
                continue
            fval = extract_field_py(field, vals)
            if fval not in spec.type_sets[sname].values:
                return False
    return True


def _encoding(
    rule: RuleSpec, spec: ArchSpec, endian: str, unit_count: int
) -> _Encoding:
    mask = match = end = 0
    for u in rule.units[:unit_count]:
        width = u.bits // 8
        shift = u.byte_offset * 8
        # Store the first stream byte in the least significant byte, regardless
        # of the width of the unit used to fetch it.
        mask |= int.from_bytes(u.mask.to_bytes(width, endian), "little") << shift
        match |= int.from_bytes(u.match.to_bytes(width, endian), "little") << shift
        end = u.byte_offset + width

    sets: list[_BitSet] = []
    for field, sname in rule.constrain:
        if any(s.unit_idx >= unit_count for s in field.segments):
            continue
        values = spec.type_sets[sname].values
        if len(values) == 1 << field.width:
            continue
        positions: list[int] = []
        for s in field.segments:
            u = rule.units[s.unit_idx]
            for bit in range(s.src_lo, s.src_lo + s.width):
                byte, bit_in_byte = divmod(bit, 8)
                if endian == "big":
                    byte = u.bits // 8 - 1 - byte
                positions.append(1 << ((u.byte_offset + byte) * 8 + bit_in_byte))
        field_mask = sum(positions)
        if not values:
            sets.append((field_mask, values))
            continue
        ones = 0
        all_ones = (1 << field.width) - 1
        for val in values:
            ones |= val
            all_ones &= val
        variable = ones ^ all_ones
        fixed_value = varying_bits = 0
        for i, bit in enumerate(positions):
            if (all_ones >> i) & 1:
                fixed_value |= bit
            if (variable >> i) & 1:
                varying_bits |= bit
        # A constrained field is disjoint from literal bits and other fields.
        # Factor out its forced bits before comparing masks for refinement.
        mask |= field_mask ^ varying_bits
        match |= fixed_value
        if len(values) != 1 << variable.bit_count():
            variable_positions = [
                (1 << i, bit) for i, bit in enumerate(positions) if variable >> i & 1
            ]
            sets.append(
                (
                    varying_bits,
                    frozenset(
                        sum(bit for source, bit in variable_positions if v & source)
                        for v in values
                    ),
                )
            )
    return _Encoding(mask, match, end, tuple(sets))


def _split_root_mask(rule: RuleSpec) -> int:
    mask = 0
    for field, _ in rule.constrain:
        if any(s.unit_idx > 0 for s in field.segments):
            for s in field.segments:
                if s.unit_idx == 0:
                    mask |= ((1 << s.width) - 1) << s.src_lo
    return mask


def build_and_verify(spec: ArchSpec) -> VerifiedSpec:
    unit_bits = int(spec.encoding["unit_bits"])
    if unit_bits not in (8, 16, 32):
        raise ValueError(f"Unsupported encoding.unit_bits: {unit_bits}")
    if len(spec.rules) >= NODE_BIT:
        raise ValueError(
            f"Root descriptor count {len(spec.rules)} exceeds 14-bit ref space"
        )

    explicit_deps = {r.rule_id: set(r.refines) for r in spec.rules}
    _, explicit_refines_map = _topo_sort_rules(spec.rules, explicit_deps, "root")

    profile_closures: dict[str, set[str]] = {}
    valid_bits = set(spec.feature_bits)
    for pname, pfeats in spec.profiles.items():
        expanded = expand_feature_expr(pfeats, spec.feature_groups, valid_bits)
        profile_closures[pname] = expand_feature_closure(expanded, spec.feature_implies)
    bit_closures = (
        {}
        if profile_closures
        else {
            bit: frozenset((bit, *spec.feature_implies.get(bit, ())))
            for bit in spec.feature_bits
        }
    )

    def matching_profiles(
        *rules: RuleSpec,
        blockers: tuple[RuleSpec, ...] = (),
        reachable: Callable[[tuple[RuleSpec, ...]], bool] | None = None,
    ) -> Iterator[str]:
        if profile_closures:
            for pname, closure in profile_closures.items():
                if all(_rule_active_in_profile(r, closure) for r in rules):
                    active = tuple(
                        r for r in blockers if _rule_active_in_profile(r, closure)
                    )
                    if not active or (reachable is not None and reachable(active)):
                        yield pname
        elif _can_coexist_without_profiles(rules, blockers, bit_closures, reachable):
            yield "<unprofiled>"

    endian = spec.encoding["endian"]
    endians = ("big", "little") if endian == "bi" else (endian,)

    non_fb_rules = [r for r in spec.rules if not r.fallback]

    def encodings(rule: RuleSpec, unit_count: int) -> tuple[_Encoding, ...]:
        return tuple(_encoding(rule, spec, order, unit_count) for order in endians)

    full = {r.rule_id: encodings(r, len(r.units)) for r in non_fb_rules}
    root = {
        r.rule_id: encodings(r, 1) if len(r.units) > 1 else full[r.rule_id]
        for r in non_fb_rules
    }
    first_tail = {
        r.rule_id: encodings(r, 2) for r in non_fb_rules if r.tail_mode == "HARD_FIRST"
    }

    # Infer strict-subset refinement edges among coexisting non-fallback rules.
    merged_deps = {k: set(v) for k, v in explicit_deps.items()}
    for a in non_fb_rules:
        apats = full[a.rule_id]
        if any(not values for _, values in apats[0].sets):
            continue
        a_expl = explicit_refines_map[a.rule_id]
        for b in non_fb_rules:
            if a.rule_id == b.rule_id:
                continue
            bpats = full[b.rule_id]
            if not bpats[0].covers_fixed_bits(apats[0]):
                continue
            if b.rule_id in a_expl or a.rule_id in explicit_refines_map[b.rule_id]:
                continue
            if not all(_rule_strict_subset(ap, bp) for ap, bp in zip(apats, bpats)):
                continue
            if next(matching_profiles(a, b), None) is None:
                continue
            merged_deps[a.rule_id].add(b.rule_id)

    sorted_rules, refines_map = _topo_sort_rules(spec.rules, merged_deps, "root")

    def conflicting_profiles(
        left: tuple[_Encoding, ...],
        right: tuple[_Encoding, ...],
        slot: tuple[_Encoding | None, ...],
        modes: tuple[RuleSpec, ...],
        earlier: list[RuleSpec],
        must_miss: tuple[_Encoding, ...] | None = None,
    ) -> Iterator[str]:
        def reachable(active: tuple[RuleSpec, ...]) -> bool:
            for i, (a, b, binding) in enumerate(zip(left, right, slot)):
                without = tuple(full[r.rule_id][i] for r in active)
                if must_miss is not None:
                    without += (must_miss[i],)
                if _has_witness(a, b, binding, without):
                    return True
            return False

        if not reachable(()):
            return
        if must_miss is None:
            a, b = modes
            blockers = tuple(
                e
                for e in earlier
                if a.rule_id in refines_map[e.rule_id]
                or b.rule_id in refines_map[e.rule_id]
            )
        else:
            # Any earlier match blocks a hard miss, regardless of refinement.
            blockers = tuple(earlier)
        yield from matching_profiles(*modes, blockers=blockers, reachable=reachable)

    conflicts: list[str] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    slot_rules: list[list[RuleSpec]] = []
    pruned_by: dict[int, dict[str, tuple[str, ...]]] = {}
    if unit_bits <= 16:
        total_root = 1 << unit_bits
        slot_rules = [[] for _ in range(total_root)]
        for r in sorted_rules:
            u0 = r.units[0]
            free_bits = [b for b in range(unit_bits) if not ((u0.mask >> b) & 1)]
            if len(free_bits) <= 12:
                for combo in range(1 << len(free_bits)):
                    op = u0.match
                    for idx, bit in enumerate(free_bits):
                        if (combo >> idx) & 1:
                            op |= 1 << bit
                    if _rule_matches_root(r, op, spec):
                        slot_rules[op].append(r)
            else:
                for op in range(total_root):
                    if _rule_matches_root(r, op, spec):
                        slot_rules[op].append(r)

        # Exclusive pruning per slot.
        for op in range(total_root):
            cand = slot_rules[op]
            if len(cand) < 2:
                continue
            excl = [r for r in cand if r.exclusive]
            if excl:
                kept = []
                for r in cand:
                    blockers = tuple(
                        e.rule_id
                        for e in excl
                        if not r.exclusive
                        and r.rule_id in explicit_refines_map[e.rule_id]
                    )
                    if blockers:
                        pruned_by.setdefault(op, {})[r.rule_id] = blockers
                    else:
                        kept.append(r)
                slot_rules[op] = kept

    # 8/16-bit rules have already passed their root checks. Reuse verification
    # across slots except where a split constraint can observe different bits.
    def candidate_slots() -> Iterator[tuple[int | None, list[RuleSpec]]]:
        if unit_bits == 32:
            yield None, [r for r in sorted_rules if not r.fallback]
            return
        root_masks = {r.rule_id: _split_root_mask(r) for r in non_fb_rules}
        slot_masks: dict[tuple[str, ...], int] = {}
        seen_slots: set[tuple[tuple[str, ...], int]] = set()
        for op, slot in enumerate(slot_rules):
            if len(slot) < 2:
                continue
            cand = [r for r in slot if not r.fallback]
            if len(cand) < 2:
                continue
            ids = tuple(r.rule_id for r in cand)
            mask = slot_masks.get(ids)
            if mask is None:
                mask = 0
                for rid in ids:
                    mask |= root_masks[rid]
                slot_masks[ids] = mask
            key = (ids, op & mask)
            if key not in seen_slots:
                seen_slots.add(key)
                yield op, cand

    for op, cand in candidate_slots():
        slot: tuple[_Encoding | None, ...]
        if op is None:
            slot = (None,) * len(endians)
            location = ""
        else:
            width = unit_bits // 8
            slot = tuple(
                _Encoding(
                    (1 << unit_bits) - 1,
                    int.from_bytes(op.to_bytes(width, order), "little"),
                    width,
                )
                for order in endians
            )
            location = f" at 0x{op:04x}"
        for i, a in enumerate(cand):
            afull = full[a.rule_id]
            aroot = root[a.rule_id]
            hard = afull if a.tail_mode == "HARD" else first_tail.get(a.rule_id)
            earlier = cand[:i]
            for b in cand[i + 1 :]:
                bfull = full[b.rule_id]
                pname = None
                if hard is not None:
                    # A pre-feature miss needs only b to be active. HARD_FIRST
                    # checks the remaining units and constraints only if a is active.
                    pname = next(
                        conflicting_profiles(aroot, bfull, slot, (b,), earlier, hard),
                        None,
                    )
                    if pname is None and a.tail_mode == "HARD_FIRST":
                        pname = next(
                            conflicting_profiles(
                                aroot, bfull, slot, (a, b), earlier, afull
                            ),
                            None,
                        )
                if pname is not None:
                    key = (pname, a.rule_id, b.rule_id)
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        conflicts.append(
                            f"HARD TAIL CONFLICT{location} in profile '{pname}': "
                            f"'{a.rule_id}' can reject before '{b.rule_id}' is tried"
                        )
                    continue

                if (
                    b.rule_id in refines_map[a.rule_id]
                    or a.rule_id in refines_map[b.rule_id]
                ):
                    continue
                for pname in conflicting_profiles(afull, bfull, slot, (a, b), earlier):
                    key = (pname, a.rule_id, b.rule_id)
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        conflicts.append(
                            f"CONFLICT{location} in profile '{pname}': "
                            f"'{a.rule_id}' ({a.source_file}) vs '{b.rule_id}' ({b.source_file})"
                        )

    if conflicts:
        msg = f"Found {len(conflicts)} conflict(s):\n" + "\n".join(conflicts[:40])
        if len(conflicts) > 40:
            msg += f"\n... (+{len(conflicts) - 40} more)"
        raise ValueError(msg)

    # Deduplicated unit-check pool (folding single-value constraints).
    # For 8/16-bit ISAs, unit 0 is indexed by the root table (tail_start_unit = 1).
    # For 32-bit ISAs, unit 0 is verified in descriptors alongside tail units (tail_start_unit = 0).
    tail_start_unit = 0 if unit_bits == 32 else 1
    tail_pool: list[UnitPattern] = []
    tail_slice_map: dict[tuple[UnitPattern, ...], int] = {}
    tail_slice_by_rule: dict[str, tuple[int, int]] = {}
    folded_by_id: dict[str, RuleSpec] = {}
    for r in sorted_rules:
        if len(r.units) <= tail_start_unit:
            tail_slice_by_rule[r.rule_id] = (0, 0)
            folded_by_id[r.rule_id] = r
            continue
        checked_list = list(r.units[tail_start_unit:])
        folded_any = False
        for field, sname in r.constrain:
            fset = spec.type_sets[sname]
            if not is_foldable_single_val(field, fset, tail_start_unit):
                continue
            only_val = next(iter(fset.values))
            for seg in field.segments:
                idx = seg.unit_idx - tail_start_unit
                u = checked_list[idx]
                smask = ((1 << seg.width) - 1) << seg.src_lo
                sval = ((only_val >> seg.dst_lo) & ((1 << seg.width) - 1)) << seg.src_lo
                checked_list[idx] = UnitPattern(
                    bits=u.bits,
                    byte_offset=u.byte_offset,
                    mask=u.mask | smask,
                    match=u.match | sval,
                )
            folded_any = True
        tail = tuple(checked_list)
        if folded_any:
            new_units = tail if tail_start_unit == 0 else (r.units[0], *tail)
            folded_by_id[r.rule_id] = replace(r, units=new_units)
        else:
            folded_by_id[r.rule_id] = r
        idx = tail_slice_map.get(tail)
        start = len(tail_pool) if idx is None else idx
        if start + (r.tail_mode == "HARD_FIRST") + (unit_bits == 32) > 0xFFFF:
            raise ValueError(f"root: '{r.rule_id}' tail index exceeds 16-bit range")
        if idx is None:
            tail_slice_map[tail] = start
            tail_pool.extend(tail)
        tail_slice_by_rule[r.rule_id] = (start, len(tail))

    desc_id_by_rule: dict[str, int] = {}
    rule_ids_ordered: list[str] = []
    for idx, r in enumerate(sorted_rules, start=1):
        desc_id_by_rule[r.rule_id] = idx
        rule_ids_ordered.append(r.rule_id)

    page_dir: list[int] = []
    unique_pages: list[tuple[int, ...]] = []
    root_refs: list[int] = []
    root_ref = 0

    if unit_bits <= 16:
        folded_slots = [[folded_by_id[r.rule_id] for r in slot] for slot in slot_rules]
        root_refs, chains, nodes, sub_refs = build_dispatch_tables(
            folded_slots, desc_id_by_rule, spec.type_sets
        )
        root_split_bits = int(spec.encoding.get("root_split_bits", 0))
        if unit_bits == 16 and root_split_bits > 0:
            page_size = 1 << root_split_bits
            page_map: dict[tuple[int, ...], int] = {}
            for base in range(0, 1 << unit_bits, page_size):
                page = tuple(root_refs[base : base + page_size])
                if page not in page_map:
                    page_map[page] = len(unique_pages)
                    unique_pages.append(page)
                page_dir.append(page_map[page])
    else:
        folded_rules = [folded_by_id[r.rule_id] for r in sorted_rules]
        root_ref, chains, nodes, sub_refs = build_root_tree(
            folded_rules, desc_id_by_rule, spec.type_sets
        )

    return VerifiedSpec(
        sorted_rules=sorted_rules,
        slot_rules=slot_rules,
        pruned_by=pruned_by,
        tail_pool=tail_pool,
        tail_slice_by_rule=tail_slice_by_rule,
        chains=chains,
        nodes=nodes,
        sub_refs=sub_refs,
        root_refs=root_refs,
        root_ref=root_ref,
        page_dir=page_dir,
        unique_pages=unique_pages,
        rule_ids_ordered=rule_ids_ordered,
        desc_id_by_rule=desc_id_by_rule,
    )
