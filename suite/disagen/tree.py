"""ISA-generic multi-level dispatch table builder for disagen."""

from __future__ import annotations

from dataclasses import dataclass

from .pattern import FieldSet, UnitPattern
from .spec import RuleSpec

NODE_BIT = 0x4000
CHAIN_BIT = 0x8000
INDEX_MASK = 0x3FFF
_SWITCH_THRESHOLD = 4
_MAX_SWITCH_WIDTH = 7


@dataclass(frozen=True)
class SwitchNode:
    """Data-driven multi-level switch node backed by sub_refs."""

    node_id: int
    table_idx: int
    fallback_ref: int
    byte_offset: int
    unit_bits: int
    shift: int
    mask: int


def _unit_entry_at(
    rule: RuleSpec, byte_offset: int, unit_bits: int, min_unit_idx: int
) -> tuple[int, UnitPattern] | None:
    for idx in range(min_unit_idx, len(rule.units)):
        u = rule.units[idx]
        if u.byte_offset == byte_offset and u.bits == unit_bits:
            return idx, u
    return None


def _rule_slice_bucket_mask(
    rule: RuleSpec,
    unit_idx: int,
    unit: UnitPattern,
    shift: int,
    width: int,
    type_sets: dict[str, FieldSet],
) -> int:
    """Return a bitmask of slice bucket values (0..(1<<width)-1) that rule can match."""

    nbuckets = 1 << width
    smask = nbuckets - 1
    rmask = (unit.mask >> shift) & smask
    rmatch = (unit.match >> shift) & smask

    if rmask == 0:
        allowed = (1 << nbuckets) - 1
    else:
        allowed = 0
        for val in range(nbuckets):
            if (val & rmask) == rmatch:
                allowed |= 1 << val

    if not rule.constrain or not type_sets:
        return allowed

    slice_hi = shift + width
    for field, sname in rule.constrain:
        # A late HARD failure aborts the chain; it is not a root miss.
        if (
            unit_idx == 0
            and rule.tail_mode in ("HARD", "HARD_FIRST")
            and any(s.unit_idx != 0 for s in field.segments)
        ):
            continue
        bit_map: list[tuple[int, int]] = []  # (field_bit, slice_bit)
        c_mask = 0
        for seg in field.segments:
            if seg.unit_idx != unit_idx:
                continue
            lo = max(seg.src_lo, shift)
            hi = min(seg.src_lo + seg.width, slice_hi)
            for b in range(lo, hi):
                sbit = b - shift
                fbit = seg.dst_lo + (b - seg.src_lo)
                bit_map.append((fbit, sbit))
                c_mask |= 1 << sbit
        if not c_mask:
            continue
        fset = type_sets.get(sname)
        if fset is None or len(fset.values) == (1 << field.width):
            continue
        allowed_proj: set[int] = set()
        for fv in fset.values:
            proj = 0
            for fbit, sbit in bit_map:
                if (fv >> fbit) & 1:
                    proj |= 1 << sbit
            allowed_proj.add(proj)
        if len(allowed_proj) == (1 << len(bit_map)):
            continue
        c_allowed = 0
        for val in range(nbuckets):
            if (allowed >> val) & 1 and (val & c_mask) in allowed_proj:
                c_allowed |= 1 << val
        allowed = c_allowed
        if not allowed:
            break

    return allowed


def _choose_switch_slice(
    rules: list[RuleSpec],
    byte_offset: int,
    unit_bits: int,
    used_mask: int,
    min_unit_idx: int,
    type_sets: dict[str, FieldSet],
) -> tuple[int, int] | None:
    """Pick the (shift, width) bit-slice in 1..7 bits minimizing lookup depth."""

    entries: list[tuple[int, UnitPattern]] = []
    for r in rules:
        ent = _unit_entry_at(r, byte_offset, unit_bits, min_unit_idx)
        if ent is None:
            return None
        entries.append(ent)

    best_score: tuple[int, int, int, float, int] | None = None
    best_slice: tuple[int, int] | None = None
    max_w = min(_MAX_SWITCH_WIDTH, unit_bits)
    n_rules = len(rules)

    for width in range(1, max_w + 1):
        smask = (1 << width) - 1
        nbuckets = 1 << width
        full_bmask = (1 << nbuckets) - 1
        for shift in range(0, unit_bits - width + 1):
            if (used_mask >> shift) & smask:
                continue
            bmasks = [
                _rule_slice_bucket_mask(r, uidx, u, shift, width, type_sets)
                for r, (uidx, u) in zip(rules, entries)
            ]
            constrained_flags = [bm != full_bmask for bm in bmasks]
            if not any(constrained_flags):
                continue
            n_constrained = sum(1 for c in constrained_flags if c)

            max_b = 0
            total = 0
            non_empty = 0
            total_constrained = 0
            for val in range(nbuckets):
                bit = 1 << val
                cnt = 0
                c_cnt = 0
                for bm, is_c in zip(bmasks, constrained_flags):
                    if bm & bit:
                        cnt += 1
                        if is_c:
                            c_cnt += 1
                if cnt:
                    non_empty += 1
                    total += cnt
                    total_constrained += c_cnt
                    if cnt > max_b:
                        max_b = cnt
            if max_b >= n_rules:
                continue
            if max_b <= _SWITCH_THRESHOLD:
                score = (0, 0, max_b, float(total - non_empty), width)
            else:
                if total == n_rules:
                    dup_tier = 0
                elif total_constrained == n_constrained or total * 4 <= n_rules * 5:
                    dup_tier = 1
                elif total <= n_rules * 2:
                    dup_tier = 2
                elif total <= n_rules * 4:
                    dup_tier = 3
                else:
                    dup_tier = 4
                avg_b = total / non_empty if non_empty else float(n_rules)
                score = (1, dup_tier, max_b, avg_b, width)
            if best_score is None or score < best_score:
                best_score = score
                best_slice = (shift, width)

    return best_slice


def _leading_switchable_run(
    cand: list[RuleSpec],
) -> tuple[list[RuleSpec], list[RuleSpec]] | None:
    """Split off a leading run of switchable multi-unit rules sharing unit[1].

    SOFT runs may precede a non-empty remainder; HARD runs are switchable only
    when they consume the entire candidate list.
    """

    if len(cand) <= _SWITCH_THRESHOLD:
        return None
    head = cand[0]
    if head.tail_mode not in ("SOFT", "HARD") or len(head.units) < 2 or head.fallback:
        return None
    mode = head.tail_mode
    u1_key = (head.units[1].byte_offset, head.units[1].bits)
    run: list[RuleSpec] = []
    for r in cand:
        if (
            r.tail_mode == mode
            and not r.fallback
            and len(r.units) >= 2
            and (r.units[1].byte_offset, r.units[1].bits) == u1_key
        ):
            run.append(r)
        else:
            break
    if len(run) <= _SWITCH_THRESHOLD:
        return None
    rest = cand[len(run) :]
    if mode == "HARD" and rest:
        return None
    return run, rest


class _TableBuilder:
    def __init__(
        self,
        desc_id_by_rule: dict[str, int],
        type_sets: dict[str, FieldSet],
        min_unit_idx: int,
    ) -> None:
        self.desc_id_by_rule = desc_id_by_rule
        self.type_sets = type_sets
        self.min_unit_idx = min_unit_idx
        self.chains: list[int] = [0]
        self.chain_map: dict[tuple[int, ...], int] = {}
        self.nodes: list[SwitchNode] = []
        self.node_map: dict[tuple[int, int, int, int, int, int], int] = {}
        self.sub_refs: list[int] = []
        self.sub_table_map: dict[tuple[int, ...], int] = {}
        self.tree_memo: dict[
            tuple[tuple[int, ...], int, tuple[tuple[tuple[int, int], int], ...]],
            int | None,
        ] = {}

    def get_chain_ref(self, ids: tuple[int, ...]) -> int:
        if not ids:
            return 0
        if len(ids) == 1:
            return ids[0]
        off = self.chain_map.get(ids)
        if off is None:
            off = len(self.chains)
            if off >= NODE_BIT:
                raise ValueError(f"Chain pool offset {off} exceeds 14-bit ref space")
            self.chains.extend(ids)
            self.chains.append(0)
            self.chain_map[ids] = off
        return CHAIN_BIT | off

    def build_switch_ref(
        self,
        rules: list[RuleSpec],
        fb_ref: int,
        used_bits: dict[tuple[int, int], int],
    ) -> int | None:
        rids = tuple(self.desc_id_by_rule[r.rule_id] for r in rules)
        ukey = tuple(sorted(used_bits.items()))
        mkey = (rids, fb_ref, ukey)
        if mkey in self.tree_memo:
            return self.tree_memo[mkey]

        if len(rules) > _SWITCH_THRESHOLD:
            candidate_units: list[tuple[int, int]] = []
            seen_pos: set[tuple[int, int]] = set()
            units = rules[0].units[self.min_unit_idx :]
            if self.min_unit_idx == 0 and any(
                r.tail_mode in ("HARD", "HARD_FIRST") for r in rules
            ):
                # Dispatch on the root only: a tail mismatch may be terminal.
                units = units[:1]
            for u in units:
                pos = (u.byte_offset, u.bits)
                if pos not in seen_pos:
                    seen_pos.add(pos)
                    if all(
                        _unit_entry_at(r, pos[0], pos[1], self.min_unit_idx) is not None
                        for r in rules[1:]
                    ):
                        candidate_units.append(pos)
            for byte_offset, unit_bits in sorted(candidate_units):
                pos = (byte_offset, unit_bits)
                used_mask = used_bits.get(pos, 0)
                chosen = _choose_switch_slice(
                    rules,
                    byte_offset,
                    unit_bits,
                    used_mask,
                    self.min_unit_idx,
                    self.type_sets,
                )
                if chosen is None:
                    continue
                shift, width = chosen
                smask = (1 << width) - 1
                child_used = {**used_bits, pos: used_mask | (smask << shift)}
                bmasks = []
                for r in rules:
                    ent = _unit_entry_at(r, byte_offset, unit_bits, self.min_unit_idx)
                    assert ent is not None
                    bmasks.append(
                        _rule_slice_bucket_mask(
                            r, ent[0], ent[1], shift, width, self.type_sets
                        )
                    )
                bucket_refs: list[int] = [0] * (1 << width)
                for val in range(1 << width):
                    bit = 1 << val
                    matched = [r for r, bm in zip(rules, bmasks) if bm & bit]
                    if matched:
                        sub_ref = self.build_switch_ref(matched, 0, child_used)
                        assert sub_ref is not None
                        bucket_refs[val] = sub_ref
                b_tuple = tuple(bucket_refs)
                table_idx = self.sub_table_map.get(b_tuple)
                if table_idx is None:
                    table_idx = len(self.sub_refs)
                    if table_idx + len(b_tuple) > 1 << 16:
                        raise ValueError(
                            f"Sub-ref table offset {table_idx} exceeds 16-bit space"
                        )
                    self.sub_refs.extend(b_tuple)
                    self.sub_table_map[b_tuple] = table_idx
                node_key = (byte_offset, unit_bits, shift, smask, table_idx, fb_ref)
                nid = self.node_map.get(node_key)
                if nid is None:
                    nid = len(self.nodes) + 1
                    if nid >= NODE_BIT:
                        raise ValueError(
                            f"Dispatch node count {nid} exceeds 14-bit space"
                        )
                    self.nodes.append(
                        SwitchNode(
                            node_id=nid,
                            table_idx=table_idx,
                            fallback_ref=fb_ref,
                            byte_offset=byte_offset,
                            unit_bits=unit_bits,
                            shift=shift,
                            mask=smask,
                        )
                    )
                    self.node_map[node_key] = nid
                res = NODE_BIT | nid
                self.tree_memo[mkey] = res
                return res

        if fb_ref != 0:
            self.tree_memo[mkey] = None
            return None
        res = self.get_chain_ref(rids)
        self.tree_memo[mkey] = res
        return res


def build_dispatch_tables(
    slot_rules: list[list[RuleSpec]],
    desc_id_by_rule: dict[str, int],
    type_sets: dict[str, FieldSet] | None = None,
) -> tuple[list[int], list[int], list[SwitchNode], list[int]]:
    """Build root_refs, chain pool, and deduplicated data-driven switch tables."""

    builder = _TableBuilder(desc_id_by_rule, type_sets or {}, min_unit_idx=1)
    root_refs: list[int] = [0] * len(slot_rules)

    def build_ref(cand: list[RuleSpec]) -> int:
        if not cand:
            return 0
        if len(cand) == 1:
            return desc_id_by_rule[cand[0].rule_id]
        split = _leading_switchable_run(cand)
        if split is not None:
            run, rest = split
            fb_ref = build_ref(rest)
            sw_ref = builder.build_switch_ref(run, fb_ref, {})
            if sw_ref is not None:
                return sw_ref
        return builder.get_chain_ref(tuple(desc_id_by_rule[r.rule_id] for r in cand))

    for op, cand in enumerate(slot_rules):
        root_refs[op] = build_ref(cand)

    return root_refs, builder.chains, builder.nodes, builder.sub_refs


def build_root_tree(
    rules: list[RuleSpec],
    desc_id_by_rule: dict[str, int],
    type_sets: dict[str, FieldSet] | None = None,
) -> tuple[int, list[int], list[SwitchNode], list[int]]:
    """Build a root SwitchNode dispatch tree starting at unit 0 (for 32-bit ISAs)."""

    builder = _TableBuilder(desc_id_by_rule, type_sets or {}, min_unit_idx=0)
    if not rules:
        return 0, builder.chains, builder.nodes, builder.sub_refs
    if len(rules) == 1:
        return (
            desc_id_by_rule[rules[0].rule_id],
            builder.chains,
            builder.nodes,
            builder.sub_refs,
        )
    non_fb = [r for r in rules if not r.fallback]
    fb = [r for r in rules if r.fallback]
    fb_ref = builder.get_chain_ref(tuple(desc_id_by_rule[r.rule_id] for r in fb))
    if len(non_fb) > _SWITCH_THRESHOLD:
        sw_ref = builder.build_switch_ref(non_fb, fb_ref, {})
        if sw_ref is not None:
            return sw_ref, builder.chains, builder.nodes, builder.sub_refs
    root_ref = builder.get_chain_ref(tuple(desc_id_by_rule[r.rule_id] for r in rules))
    return root_ref, builder.chains, builder.nodes, builder.sub_refs
